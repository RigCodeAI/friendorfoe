// Compiled with `tsc --noEmit`, never run: checks the published types read the
// way the README shows them.
import type { IncomingMessage } from 'node:http'

import { Detector, sealPolicy, type Finding, type ResponseCheck } from '..'

declare const req: IncomingMessage

const detector = new Detector(sealPolicy('{"policy_name":"types"}', 'secret'), {
  mode: 'observe',
  policyHmacSecret: 'secret',
  jwtSecret: new Uint8Array(32),
})
const mode: 'enforce' | 'observe' = detector.mode

const check = detector.checkRequest({
  method: req.method ?? 'GET',
  path: '/items',
  query: 'page=2',
  headers: req.headers,
  body: Buffer.from('{}'),
  clientIp: req.socket.remoteAddress,
})
const blocking: Finding | null = check.blocking
const response: ResponseCheck = check.checkResponse(200, 'ok')
const body: Buffer | undefined = response.body
const disposition: 'deny' | 'divert' | 'conflict' | undefined = blocking?.disposition

// @ts-expect-error mode is a closed set
new Detector('{}', { mode: 'block' })
// @ts-expect-error path is required
detector.checkRequest({ method: 'GET' })

export { mode, body, disposition }
