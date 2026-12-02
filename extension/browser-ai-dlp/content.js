(() => {
  'use strict';

  const policy = globalThis.ScarletAIDLPPolicy;
  const inspection = globalThis.ScarletAIDLPInspection;
  const inScope = () => location.origin === policy.origin && location.pathname === policy.page && !location.search && window.top === window;
  if (!policy || !inspection || !inScope() || !['observe', 'block'].includes(policy.mode) || !Array.isArray(policy.categories) ||
      !policy.categories.length || policy.categories.some(value => !inspection.categories.includes(value))) return;

  const formSelector = 'form[data-scarlet-ai-dlp]';
  const promptSelector = 'textarea[data-scarlet-ai-prompt]';
  const attachmentSelector = 'input[type=file][data-scarlet-ai-attachment]';
  const protectedCategories = new Set(policy.categories);
  const pending = new WeakSet();
  const releases = new WeakMap();
  const attachmentObservations = new WeakMap();
  const blocking = policy.mode === 'block';
  const categoryNames = {email: '电子邮箱', phone: '手机号码', national_id: '身份证号', financial_account: '银行卡号'};
  const reasons = {
    page_contract: '受管页面的提交配置不受支持',
    clipboard_format: '剪贴板没有可检查的纯文本',
    text_limit: '文本超过检查上限',
    text_format: '文本格式不受支持',
    file_type: '仅支持 UTF-8 TXT 或 CSV 附件',
    file_limit: '附件超过检查上限',
    file_format: '附件编码或结构不受支持',
    changed: '检查期间内容发生变化，请重新提交'
  };

  function showStatus(form, channel, outcome, text) {
    let status = Element.prototype.querySelector.call(form, ':scope > [data-scarlet-ai-dlp-status]');
    if (!status) {
      status = document.createElement('p');
      status.dataset.scarletAiDlpStatus = '';
      status.setAttribute('role', 'status');
      Node.prototype.appendChild.call(form, status);
    }
    status.dataset.outcome = outcome;
    status.dataset.channel = channel;
    status.dataset.policyVersion = policy.version;
    status.textContent = text;
  }

  function report(form, channel, inspectionResult) {
    const hits = inspectionResult.categories.filter(value => protectedCategories.has(value));
    const outcome = !inspectionResult.complete ? 'unsupported' : hits.length ? 'matched' : 'clear';
    const label = blocking ? '已阻止' : '已观察';
    showStatus(form, channel, outcome, outcome === 'unsupported' ? `赤翎 ${label}。${reasons[inspectionResult.reason]}。` :
      outcome === 'matched' ? `赤翎 ${label}。检测类别为${hits.map(value => categoryNames[value]).join('、')}。` : '赤翎检查通过。');
    return outcome === 'clear';
  }

  function unsupported(reason) {
    return {complete: false, reason, categories: []};
  }

  function snapshot(form, submitter) {
    try {
      const action = new URL(form.action);
      if (!inScope() || action.origin !== policy.origin || action.pathname !== policy.page || action.search || action.hash ||
          action.username || action.password || form.method !== 'post' || form.enctype !== 'multipart/form-data' ||
          form.target !== '_self' || submitter &&
          ['formaction', 'formenctype', 'formmethod', 'formtarget'].some(name => submitter.hasAttribute(name))) return null;
      const prompts = form.querySelectorAll(promptSelector);
      const attachments = form.querySelectorAll(attachmentSelector);
      if (prompts.length !== 1 || attachments.length !== 1) return null;
      const prompt = prompts[0];
      const input = attachments[0];
      if (prompt.form !== form || input.form !== form || input.multiple || prompt.disabled || input.disabled ||
          prompt.name !== 'prompt' || input.name !== 'attachment' || Array.from(form.elements).some(element =>
            element.name && element !== prompt && element !== input)) return null;
      return {prompt, input, value: prompt.value, file: input.files[0], submitter};
    } catch {
      return null;
    }
  }

  function sameSnapshot(first, second) {
    return first && second && first.prompt === second.prompt && first.input === second.input &&
      first.value === second.value && first.file === second.file && first.submitter === second.submitter;
  }

  function stop(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  window.addEventListener('paste', event => {
    if (!inScope()) return;
    const target = event.target;
    if (!(target instanceof HTMLTextAreaElement) || !target.matches(promptSelector) || !target.form?.matches(formSelector)) return;
    const clipboard = event.clipboardData;
    // Scan the final field so a paste can form a sensitive value at its boundary.
    let result = unsupported('clipboard_format');
    if (clipboard && !clipboard.files.length && clipboard.types.includes('text/plain')) {
      const pasted = clipboard.getData('text/plain');
      const {value, selectionStart, selectionEnd} = target;
      result = value.length + pasted.length - (selectionEnd - selectionStart) > inspection.textLimit ? unsupported('text_limit') :
        inspection.inspectText(value.slice(0, selectionStart) + pasted + value.slice(selectionEnd));
    }
    if (!report(target.form, 'paste', result) && blocking) stop(event);
  }, true);

  window.addEventListener('change', event => {
    if (!inScope()) return;
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !input.matches(attachmentSelector) || !input.form?.matches(formSelector)) return;
    const {form} = input;
    const file = input.files[0];
    const sequence = {};
    attachmentObservations.set(input, sequence);
    if (!file) return;
    if (blocking) stop(event);
    showStatus(form, 'attachment', 'pending', '赤翎正在检查附件。');
    const inspected = input.multiple ? Promise.resolve(unsupported('page_contract')) : inspection.inspectFile(file);
    void inspected.then(result => {
      if (!inScope() || attachmentObservations.get(input) !== sequence || input.files[0] !== file) return;
      report(form, 'attachment', result);
    });
  }, true);

  window.addEventListener('submit', event => {
    if (!inScope()) return;
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.matches(formSelector)) return;
    const submitter = event.submitter;
    const release = releases.get(form);
    const current = snapshot(form, submitter);
    if (release) {
      releases.delete(form);
      if (sameSnapshot(release, current)) return;
      stop(event);
      report(form, 'submit', unsupported('changed'));
      return;
    }
    if (pending.has(form)) {
      stop(event);
      return;
    }
    if (!current) {
      if (blocking) stop(event);
      report(form, 'submit', unsupported('page_contract'));
      return;
    }
    const promptResult = inspection.inspectText(current.value);
    if (!report(form, 'submit', promptResult) && blocking) {
      stop(event);
      return;
    }
    if (!current.file) return;
    stop(event);
    const observation = {};
    attachmentObservations.set(current.input, observation);
    pending.add(form);
    showStatus(form, 'submit', 'pending', '赤翎正在检查附件。');
    void inspection.inspectFile(current.file).then(result => {
      if (!sameSnapshot(current, snapshot(form, submitter))) {
        report(form, 'submit', unsupported('changed'));
        return;
      }
      if (attachmentObservations.get(current.input) !== observation) return;
      const combined = !promptResult.complete ? promptResult : !result.complete ? result :
        {complete: true, categories: [...new Set([...promptResult.categories, ...result.categories])]};
      if (!report(form, 'submit', combined) && blocking) return;
      releases.set(form, current);
      try {
        if (submitter) HTMLFormElement.prototype.requestSubmit.call(form, submitter);
        else HTMLFormElement.prototype.requestSubmit.call(form);
      } catch {
        report(form, 'submit', unsupported('changed'));
      } finally {
        releases.delete(form);
      }
    }).finally(() => pending.delete(form));
  }, true);

  function markReady() {
    for (const form of document.querySelectorAll(formSelector)) {
      if (snapshot(form, null)) {
        form.dataset.scarletAiDlpReady = policy.mode;
        form.dataset.scarletAiDlpVersion = policy.version;
      }
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', markReady, {once: true});
  else markReady();
})();
