import assert from 'node:assert/strict';
import {test} from 'node:test';
import './inspection.js';

const {inspectText, inspectFile} = globalThis.ScarletAIDLPInspection;

test('recognizes the four bounded local data formats and verifies both checksums', () => {
  assert.deepEqual(inspectText('a@example.test 13900000000 11010519491231002x 4111111111111111'), {
    complete: true, categories: ['email', 'phone', 'national_id', 'financial_account']
  });
  assert.deepEqual(inspectText('110105194912310021 4111111111111112 8888888888888888 1234567'), {complete: true, categories: []});
  assert.deepEqual(inspectText('Contact a@example.test.'), {complete: true, categories: ['email']});
  assert.equal(inspectText('短'.repeat(23000)).complete, false);
  assert.equal(inspectText('x\0y').reason, 'text_format');
  assert.equal(inspectText('a'.repeat(257)).reason, 'text_limit');
});

test('checks UTF-8 TXT and parsed CSV, reporting bounded or unsupported captures', async () => {
  function file(data, name = 'sample.csv', type = 'text/csv') {
    return new File([data], name, {type});
  }
  const quoted = file('"comment","data"\r\n"some ""quoted""\r\ntext","fixture@example.test"');
  assert.deepEqual(await inspectFile(quoted), {complete: true, categories: ['email']});
  assert.deepEqual(await inspectFile(file('a,b,\n1,2,\n')), {complete: true, categories: []});
  assert.deepEqual(await inspectFile(file('hello\n13900000000', 'x.TXT', 'text/plain')), {complete: true, categories: ['phone']});
  for (const invalid of [file('a,b\n1'), file('a"b,c'), file('"unclosed'), file('"closed" suffix'), file('')]) {
    assert.equal((await inspectFile(invalid)).reason, 'file_format');
  }
  assert.equal((await inspectFile(file(new Uint8Array([0xff])))).reason, 'file_format');
  assert.equal((await inspectFile(file('ordinary text', 'sample.pdf', 'application/pdf'))).reason, 'file_type');
  assert.equal((await inspectFile(file('%PDF-1.7', 'sample.txt', 'text/plain'))).reason, 'file_type');
  assert.equal((await inspectFile(file('x'.repeat(257 * 1024), 'sample.txt', 'text/plain'))).reason, 'file_limit');
});
