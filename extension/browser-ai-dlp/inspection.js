(() => {
  'use strict';

  // Keep scalar shapes and check digits aligned with backend/internal/dataformat.
  const categories = Object.freeze(['email', 'phone', 'national_id', 'financial_account']);
  const nationalWeights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  const textLimit = 64 * 1024;
  const fileLimit = 256 * 1024;
  const tokenLimit = 16384;
  const encoder = new TextEncoder();

  function nationalID(value) {
    if (!/^[1-9][0-9]{5}(18|19|20)[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]$/.test(value)) return false;
    const sum = nationalWeights.reduce((total, weight, index) => total + Number(value[index]) * weight, 0);
    return value[17].toUpperCase() === '10X98765432'[sum % 11];
  }

  function card(value) {
    if (!/^[1-9][0-9]{15,18}$/.test(value) || value === value[0].repeat(value.length)) return false;
    let sum = 0;
    for (let index = 0; index < value.length; index++) {
      let digit = Number(value[index]);
      if ((value.length - index) % 2 === 0) digit *= 2;
      sum += digit > 9 ? digit - 9 : digit;
    }
    return sum % 10 === 0;
  }

  const matches = {
    email: value => /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,63}$/.test(value),
    phone: value => /^(\+86[- ]?)?1[3-9][0-9]{9}$/.test(value),
    national_id: nationalID,
    financial_account: card
  };

  function incomplete(reason) {
    return {complete: false, reason, categories: []};
  }

  function inspectScalars(values, scalarLimit = textLimit) {
    const found = new Set();
    let tokens = 0;
    for (const value of values) {
      if (value.length > scalarLimit || !value.isWellFormed() || encoder.encode(value).length > scalarLimit) return incomplete('text_limit');
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u.test(value)) return incomplete('text_format');
      for (const [token] of value.matchAll(/[\p{L}\p{N}@._+-]+/gu)) {
        if (++tokens > tokenLimit || encoder.encode(token).length > 256) return incomplete('text_limit');
        const candidate = token.replace(/^\.+|\.+$/g, '');
        for (const category of categories) if (matches[category](candidate)) found.add(category);
      }
    }
    return {complete: true, categories: categories.filter(category => found.has(category))};
  }

  function csvFields(text) {
    const fields = [];
    let width = 0;
    let columns = 0;
    let offset = 0;
    while (offset < text.length) {
      if (fields.length === tokenLimit) return null;
      let field = '';
      if (text[offset] === '"') {
        let closed = false;
        for (offset++; offset < text.length; offset++) {
          if (text[offset] !== '"') {
            field += text[offset];
          } else if (text[offset + 1] === '"') {
            field += '"';
            offset++;
          } else {
            closed = true;
            offset++;
            break;
          }
          if (field.length > textLimit) return null;
        }
        if (!closed) return null;
      } else {
        const start = offset;
        while (offset < text.length && !',\r\n'.includes(text[offset])) {
          if (text[offset] === '"') return null;
          offset++;
        }
        field = text.slice(start, offset);
      }
      fields.push(field);
      columns++;
      if (text[offset] === ',') {
        offset++;
        if (offset < text.length) continue;
        if (fields.length === tokenLimit) return null;
        fields.push('');
        columns++;
      } else if (text[offset] === '\r' && text[offset + 1] === '\n') {
        offset += 2;
      } else if (text[offset] === '\n') {
        offset++;
      } else if (offset !== text.length) {
        return null;
      }
      if (width && width !== columns) return null;
      width = columns;
      columns = 0;
    }
    return fields.length ? fields : null;
  }

  const fileTypes = {
    txt: new Set(['', 'text/plain']),
    csv: new Set(['', 'text/plain', 'text/csv', 'application/csv', 'application/vnd.ms-excel'])
  };

  async function inspectFile(file) {
    const extension = /\.(txt|csv)$/i.exec(file.name)?.[1].toLowerCase();
    if (!extension || !fileTypes[extension].has(file.type.toLowerCase())) return incomplete('file_type');
    if (file.size > fileLimit) return incomplete('file_limit');
    try {
      const raw = await file.arrayBuffer();
      if (raw.byteLength !== file.size || raw.byteLength > fileLimit) return incomplete('file_limit');
      const text = new TextDecoder('utf-8', {fatal: true}).decode(raw);
      if (text.slice(0, 1024).includes('%PDF-') || /^(?:PK[\x03\x05\x07]|BZh[1-9]|Rar!|%!PS|\{\\rtf|<\?xml)/.test(text.trimStart()) || text.slice(257, 262) === 'ustar') {
        return incomplete('file_type');
      }
      const values = extension === 'csv' ? csvFields(text) : [text];
      if (!values) return incomplete('file_format');
      return inspectScalars(values, extension === 'txt' ? fileLimit : textLimit);
    } catch {
      return incomplete('file_format');
    }
  }

  globalThis.ScarletAIDLPInspection = Object.freeze({categories, textLimit, inspectText: value => inspectScalars([value]), inspectFile});
})();
