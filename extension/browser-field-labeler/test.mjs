import test from 'node:test'
import assert from 'node:assert/strict'
import { collectCurrentPageFields, collectFromActiveTab, platformImportUrl } from './collect.js'
test('explicit active-tab action reads labels while never accessing input values', async () => {
  const element = (tag, attrs, text = '') => ({tagName:tag.toUpperCase(),getAttribute:key=>attrs[key]??null,getClientRects:()=>[{}],closest:()=>null,querySelector:()=>null,labels:[],textContent:text,get value(){throw new Error('value access forbidden')}})
  const fields=[element('input',{name:'phone','aria-label':'联系电话'}),element('input',{name:'password',type:'password'}),element('textarea',{name:'description'},'PRIVATE RAW CONTENT'),element('th',{},'经营收入'),element('input',{name:'api_token'})]
  globalThis.document={querySelectorAll:()=>fields}
  globalThis.location={origin:'https://synthetic.invalid',pathname:'/business',search:'?secret=excluded',hash:'#excluded'}
  const calls=[]
  const chrome={tabs:{query:async query=>{calls.push(query);return [{id:7,url:'https://synthetic.invalid/business'}]}},scripting:{executeScript:async action=>{calls.push(action);return [{result:action.func()}]}}}
  const payload=await collectFromActiveTab(chrome)
  assert.equal(payload.fields.length,3)
  assert.equal(payload.fields[2].label,'经营收入')
  assert.ok(!JSON.stringify(payload).includes('PRIVATE RAW CONTENT'))
  assert.ok(!JSON.stringify(payload).includes('password'))
  assert.deepEqual(calls[0],{active:true,currentWindow:true})
  assert.deepEqual(calls[1].target,{tabId:7})
  assert.equal(calls[1].func,collectCurrentPageFields)
})
test('handoff stays in hash, targets selected workspace and carries no session credential',()=>{
 const payload={version:1,page:{origin:'https://synthetic.invalid',path:'/business',title:''},fields:[{name:'收入',label:'营业收入'}]}
 const url=new URL(platformImportUrl('https://platform.invalid/#/workspace/overview',payload))
 assert.equal(url.search,'')
 assert.ok(url.hash.startsWith('#/workspace/capabilities?tab=browser&annotation='))
 const token=new URLSearchParams(url.hash.split('?')[1]).get('annotation')
 assert.deepEqual(JSON.parse(Buffer.from(token,'base64url').toString('utf8')),payload)
 assert.throws(()=>platformImportUrl('javascript:alert(1)',payload))
 assert.throws(()=>platformImportUrl('https://user:secret@platform.invalid/#/workspace/overview',payload))
})

test('popup reads and hands off through the active browser API namespace', async t => {
  for (const namespace of ['browser', 'chrome']) {
    await t.test(namespace, async () => {
      class Element {
        constructor() { this.dataset = {}; this.children = []; this.listeners = {} }
        addEventListener(name, handler) { this.listeners[name] = handler }
        append(...nodes) { this.children.push(...nodes) }
        replaceChildren(...nodes) { this.children = nodes }
        querySelectorAll() { return this.children.flatMap(label => label.children.filter(input => input.checked)) }
      }
      const elements = Object.fromEntries(['authorized', 'collect', 'status', 'scope', 'fields', 'preview', 'send', 'platform'].map(id => [id, new Element()]))
      elements.platform.value = 'https://platform.invalid/#/workspace/overview'
      const payload = { version: 1, page: { origin: 'https://synthetic.invalid', path: '/form' }, fields: [{ name: 'dept', label: '部门' }] }
      const calls = []
      const api = {
        tabs: {
          query: async () => { calls.push('query'); return [{ id: 4, url: 'https://synthetic.invalid/form' }] },
          create: async ({ url }) => { calls.push(url) },
        },
        scripting: { executeScript: async () => { calls.push('execute'); return [{ result: payload }] } },
      }
      const previous = { document: globalThis.document, browser: globalThis.browser, chrome: globalThis.chrome }
      try {
        Object.assign(globalThis, { document: { getElementById: id => elements[id], createElement: () => new Element() }, chrome: undefined, browser: undefined, [namespace]: api })
        await import(`./popup.js?namespace=${namespace}`)
        await elements.collect.listeners.click()
        assert.deepEqual(calls, [])
        elements.authorized.checked = true
        elements.authorized.listeners.change()
        await elements.collect.listeners.click()
        assert.equal(elements.preview.hidden, false)
        await elements.send.listeners.click()
        assert.deepEqual(calls.slice(0, 2), ['query', 'execute'])
        assert.equal(calls[2], platformImportUrl(elements.platform.value, payload))
        assert.equal(elements.preview.hidden, true)
        assert.deepEqual(elements.fields.children, [])
      } finally {
        Object.assign(globalThis, previous)
      }
    })
  }
})
