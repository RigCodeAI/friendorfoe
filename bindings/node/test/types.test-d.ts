// Compiled with `tsc --noEmit`, never run: checks the published types read the
// way the README shows them.
import type { IncomingMessage } from 'node:http'

import { Detector, sealPolicy, type Finding, type ResponseCheck, type StepUp } from '..'

declare const req: IncomingMessage

const detector = new Detector(sealPolicy('{"policy_name":"types"}', 'secret'), {
  mode: 'observe',
  policyHmacSecret: 'secret',
  jwtSecret: new Uint8Array(32),
  stepUpSecret: 'a-key-from-the-login-service',
})
new Detector('{}', { stepUpSecret: new Uint8Array(32) })
const mode: 'enforce' | 'observe' = detector.mode

const check = detector.checkRequest({
  method: req.method ?? 'GET',
  path: '/items',
  query: 'page=2',
  headers: req.headers,
  body: Buffer.from('{}'),
  clientIp: req.socket.remoteAddress,
})
const ephemeral: boolean = check.ephemeralSession
const blocking: Finding | null = check.blocking
const response: ResponseCheck = check.checkResponse(200, 'ok')
const body: Buffer | undefined = response.body
const disposition: 'deny' | 'divert' | 'conflict' | 'step_up' | undefined = blocking?.disposition
// @ts-expect-error 'step_up' is a disposition a host has to handle
const beforeStepUp: 'deny' | 'divert' | 'conflict' | undefined = blocking?.disposition

const stepUp: StepUp | undefined = blocking?.stepUp
const challenge: string | undefined = stepUp?.challenge
const action: string | undefined = stepUp?.action
const acrValues: string[] | undefined = stepUp?.acrValues
const maxAgeSeconds: number | undefined = stepUp?.maxAgeSeconds

// @ts-expect-error mode is a closed set
new Detector('{}', { mode: 'block' })
// @ts-expect-error path is required
detector.checkRequest({ method: 'GET' })

export { mode, ephemeral, body, disposition, beforeStepUp, challenge, action, acrValues, maxAgeSeconds }

import { checkedJson } from '../express'
checkedJson(new Detector('{}'), () => ({'X-Client-Cert':'A'}), ({ principalId }) => ({principalId}))
