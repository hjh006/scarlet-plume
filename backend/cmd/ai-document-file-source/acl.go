package main

import (
	"errors"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

const maxACLDepth = 16

type fileACL struct {
	Folders    []aclFolder      `json:"folders,omitempty"`
	Identities []sourceIdentity `json:"identities"`
	Groups     []aclGroup       `json:"groups,omitempty"`
	Rules      []aclRule        `json:"rules"`
}

type aclFolder struct {
	ID       string `json:"id"`
	ParentID string `json:"parentId,omitempty"`
}

type sourceIdentity struct {
	aisecurity.Identity
	SubjectID string `json:"subjectId"`
}

type aclGroup struct {
	ID         string   `json:"id"`
	SubjectIDs []string `json:"subjectIds"`
}

type aclScope struct {
	ApplicationID string `json:"applicationId"`
	ResourceID    string `json:"resourceId"`
}

type aclRule struct {
	aclScope
	SubjectID              string    `json:"subjectId,omitempty"`
	GroupID                string    `json:"groupId,omitempty"`
	Effect                 string    `json:"effect"`
	AuthorizationExpiresAt time.Time `json:"authorizationExpiresAt,omitzero"`
}

type sourceACL struct {
	parents    map[string]string
	identities map[aisecurity.Identity]string
	groups     map[string]map[string]bool
	rules      map[aclScope][]aclRule
}

func (c *sourceConfig) indexACL(config *fileACL) error {
	if config == nil {
		for _, doc := range c.documents {
			if doc.ParentID != "" || doc.ParentVersion != "" {
				return errors.New("parent bindings require document source access configuration")
			}
		}
		return nil
	}
	if len(config.Folders) > 512 || len(config.Identities) > 4096 || len(config.Groups) > 256 || len(config.Rules) > 4096 {
		return errors.New("document source access configuration exceeds limits")
	}
	acl := sourceACL{
		parents:    make(map[string]string, len(config.Folders)+len(c.documents)),
		identities: make(map[aisecurity.Identity]string, len(config.Identities)),
		groups:     make(map[string]map[string]bool, len(config.Groups)),
		rules:      make(map[aclScope][]aclRule),
	}
	for _, folder := range config.Folders {
		_, duplicate := acl.parents[folder.ID]
		if !identifier.MatchString(folder.ID) || duplicate || c.documents[folder.ID].ID != "" ||
			c.documents[folder.ParentID].ID != "" {
			return errors.New("invalid or duplicate document folder")
		}
		acl.parents[folder.ID] = folder.ParentID
	}
	for id, doc := range c.documents {
		parent := c.documents[doc.ParentID]
		if parent.ID != "" {
			if doc.ParentVersion != parent.Version || doc.ACLVersion != parent.ACLVersion {
				return errors.New("document chunk parent version or shared ACL revision does not match")
			}
		} else if doc.ParentVersion != "" {
			return errors.New("document parent version requires a parent document")
		}
		acl.parents[id] = doc.ParentID
	}
	for id := range acl.parents {
		for depth, ancestor := 0, id; ancestor != ""; depth++ {
			parent, exists := acl.parents[ancestor]
			if !exists || depth >= maxACLDepth {
				return errors.New("unknown, cyclic or over-depth document parent")
			}
			ancestor = parent
		}
	}
	for _, identity := range config.Identities {
		if !identifier.MatchString(identity.ApplicationID) || !identifier.MatchString(identity.PrincipalID) ||
			!identifier.MatchString(identity.SubjectID) || acl.identities[identity.Identity] != "" {
			return errors.New("invalid or duplicate document subject mapping")
		}
		acl.identities[identity.Identity] = identity.SubjectID
	}
	for _, group := range config.Groups {
		if !identifier.MatchString(group.ID) || acl.groups[group.ID] != nil || len(group.SubjectIDs) > 4096 {
			return errors.New("invalid or duplicate document subject group")
		}
		members := make(map[string]bool, len(group.SubjectIDs))
		for _, member := range group.SubjectIDs {
			if !identifier.MatchString(member) || members[member] {
				return errors.New("invalid or duplicate document group member")
			}
			members[member] = true
		}
		acl.groups[group.ID] = members
	}
	for _, rule := range config.Rules {
		_, exists := acl.parents[rule.ResourceID]
		if !identifier.MatchString(rule.ApplicationID) || !exists ||
			(rule.SubjectID == "") == (rule.GroupID == "") ||
			(rule.SubjectID != "" && !identifier.MatchString(rule.SubjectID)) ||
			(rule.GroupID != "" && acl.groups[rule.GroupID] == nil) ||
			(rule.Effect != "allow" && rule.Effect != "deny") ||
			(rule.Effect == "allow") == rule.AuthorizationExpiresAt.IsZero() {
			return errors.New("invalid document access rule")
		}
		acl.rules[rule.aclScope] = append(acl.rules[rule.aclScope], rule)
	}
	c.access = acl
	return nil
}

func (c sourceConfig) permissionExpiry(identity aisecurity.Identity, id string, now time.Time) time.Time {
	direct := c.grants[grantKey{Identity: identity, DocumentID: id}]
	if c.access.identities == nil {
		return direct
	}
	subject := c.access.identities[identity]
	doc, exists := c.documents[id]
	if subject == "" || !exists {
		return time.Time{}
	}
	expiry := c.access.expiry(identity.ApplicationID, subject, id, direct)
	// A chunk's own grants cannot expand who may read its parent document.
	for parent := c.documents[doc.ParentID]; parent.ID != "" && expiry.After(now); parent = c.documents[parent.ParentID] {
		direct = c.grants[grantKey{Identity: identity, DocumentID: parent.ID}]
		if parentExpiry := c.access.expiry(identity.ApplicationID, subject, parent.ID, direct); parentExpiry.Before(expiry) {
			expiry = parentExpiry
		}
	}
	return expiry
}

func (a sourceACL) expiry(application, subject, resource string, expiry time.Time) time.Time {
	for node := resource; node != ""; node = a.parents[node] {
		for _, rule := range a.rules[aclScope{ApplicationID: application, ResourceID: node}] {
			if rule.SubjectID != subject && !a.groups[rule.GroupID][subject] {
				continue
			}
			if rule.Effect == "deny" {
				return time.Time{}
			}
			if rule.AuthorizationExpiresAt.After(expiry) {
				expiry = rule.AuthorizationExpiresAt
			}
		}
	}
	return expiry
}
