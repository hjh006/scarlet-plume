import {readFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {pathToFileURL} from 'node:url';

const page = readFileSync(new URL('managed-chat.html', import.meta.url));

export function managedChatFixture() {
  let submits = 0;
  const server = createServer((req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if ((req.url === '/managed-chat' || req.url === '/managed-chat-other') && req.method === 'GET') {
      res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'}).end(page);
      return;
    }
    if (req.url === '/managed-chat' && req.method === 'POST') {
      submits++;
      req.resume();
      req.on('end', () => res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'})
        .end('<meta charset=utf-8><p>示例已提交</p><a href="/managed-chat">返回示例</a>'));
      return;
    }
    res.writeHead(404).end();
  });
  return {server, submissions: () => submits};
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  managedChatFixture().server.listen(4179, '127.0.0.1', () => console.log('http://127.0.0.1:4179/managed-chat'));
}
