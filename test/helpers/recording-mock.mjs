// Usage: node recording-mock.mjs <port-file> <log-file> [gate-options-json]
//
// Option `refuseSubmits: n` answers the first n submits with a 422 refusal,
// `registry_evidence_unavailable` unless `refuseId` names another, without forwarding them.

import fs from 'node:fs';
import http from 'node:http';
import { createGate } from './gate-fake.mjs';

const [portFile, logFile, options] = process.argv.slice(2);
const gateOptions = options ? JSON.parse(options) : {};
const mock = createGate(gateOptions);
let refusalsLeft = gateOptions.refuseSubmits || 0;
const upstream = new URL(await mock.listen(0, '127.0.0.1'));

const proxy = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    if (req.url === '/v1/submit' && refusalsLeft > 0) {
      refusalsLeft--;
      const response = JSON.stringify({ error: { id: gateOptions.refuseId || 'registry_evidence_unavailable', message: 'The request could not be processed.' } });
      fs.appendFileSync(
        logFile,
        JSON.stringify({ url: req.url, status: 422, headers: req.headers, body: body.toString('base64'), response }) + '\n'
      );
      res.writeHead(422, { 'content-type': 'application/json' });
      return res.end(response);
    }
    const forward = http.request(
      { hostname: upstream.hostname, port: upstream.port, path: req.url, method: req.method, headers: req.headers },
      (up) => {
        const out = [];
        up.on('data', (chunk) => out.push(chunk));
        up.on('end', () => {
          const response = Buffer.concat(out);
          fs.appendFileSync(
            logFile,
            JSON.stringify({
              url: req.url,
              status: up.statusCode,
              headers: req.headers,
              body: body.toString('base64'),
              response: response.toString('utf8'),
            }) + '\n'
          );
          res.writeHead(up.statusCode, up.headers);
          res.end(response);
        });
      }
    );
    forward.on('error', (error) => {
      res.writeHead(502);
      res.end(String(error));
    });
    forward.end(body);
  });
});

proxy.listen(0, '127.0.0.1', () => fs.writeFileSync(portFile, String(proxy.address().port)));
