// The Node binding end to end, against the fleet fixture policy.
'use strict'

const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')

const { Detector, sealPolicy } = require('..')

const fixtures = path.join(__dirname, '..', '..', '..', 'crates', 'friendorfoe', 'fixtures')
const FLEET_POLICY = fs.readFileSync(path.join(fixtures, 'fleet_policy.json'), 'utf8')
const FLEET_SECRET = 'fixture-policy-hmac-secret-v1'
const AMBER = { 'x-client-cert': 'CERT-AMBER-1' }

const fleet = (options = {}) =>
  new Detector(FLEET_POLICY, { policyHmacSecret: FLEET_SECRET, ...options })

test('in-scope read is allowed through both checks', () => {
  const check = fleet().checkRequest({
    method: 'GET',
    path: '/api/v1/units/AMBER-1/position',
    headers: AMBER,
    clientIp: '192.0.2.10',
  })
  assert.equal(check.allowed, true)
  assert.equal(check.blocking, null)
  assert.equal(check.principalId, 'AMBER-1')
  assert.equal(check.actorClass, 'human')
  assert.equal(check.session.length, 64)

  const response = check.checkResponse(200, '{"id":"AMBER-1","status":"ok"}')
  assert.equal(response.allowed, true)
  assert.equal(response.body, undefined)
  assert.equal(check.finished, true)
})

test('out-of-scope read is blocked', () => {
  const check = fleet().checkRequest({
    method: 'GET',
    path: '/api/v1/units/BIRCH-1/position',
    headers: AMBER,
  })
  assert.equal(check.allowed, false)
  const finding = check.blocking
  assert.equal(finding.layer, 'invariant')
  assert.equal(finding.disposition, 'deny')
  assert.equal(finding.reason, 'resource_scope_violation')
  assert.match(finding.cwe, /^CWE-/)
  assert.equal(typeof finding.detail, 'object')
})

test('SQL injection is blocked however the query arrives', () => {
  const detector = fleet()
  const queries = [
    'q=1%27+OR+%271%27%3D%271',
    '?q=1%27+OR+%271%27%3D%271',
    { q: "1' OR '1'='1" },
    { q: ['safe', "1' OR '1'='1"] },
    [['q', "1' OR '1'='1"]],
  ]
  for (const query of queries) {
    const check = detector.checkRequest({ method: 'GET', path: '/api/v1/search', query })
    assert.equal(check.blocking?.reason, 'sql_injection', JSON.stringify(query))
  }
})

test('headers may be pairs, or an object with repeated and missing values', () => {
  const detector = fleet()
  const asPairs = detector.checkRequest({
    method: 'GET',
    path: '/api/v1/units/AMBER-1/position',
    headers: [
      ['X-Client-Cert', 'CERT-AMBER-1'],
      ['Accept', '*/*'],
    ],
  })
  assert.equal(asPairs.principalId, 'AMBER-1')

  const asObject = detector.checkRequest({
    method: 'GET',
    path: '/api/v1/units/AMBER-1/position',
    headers: { ...AMBER, 'set-cookie': ['a=1', 'b=2'], 'x-absent': undefined },
  })
  assert.equal(asObject.principalId, 'AMBER-1')
})

test('observing reports but blocks nothing', () => {
  const detector = fleet({ mode: 'observe' })
  assert.equal(detector.mode, 'observe')
  const check = detector.checkRequest({
    method: 'GET',
    path: '/api/v1/units/BIRCH-1/position',
    headers: AMBER,
  })
  assert.equal(check.allowed, true)
  assert.deepEqual(
    check.observed.map((finding) => finding.reason),
    ['resource_scope_violation'],
  )
})

test("another scope's value is stopped on the way out", () => {
  const check = fleet().checkRequest({
    method: 'GET',
    path: '/api/v1/reports/summary',
    headers: AMBER,
  })
  assert.equal(check.allowed, true)
  const response = check.checkResponse(200, Buffer.from('{"rows":[{"lat":"48.6289"}]}'))
  assert.equal(response.allowed, false)
  assert.equal(response.blocking.layer, 'egress')
  assert.equal(response.blocking.reason, 'sensitive_value_egress')
})

test('touching a canary diverts', () => {
  const check = fleet().checkRequest({
    method: 'GET',
    path: '/api/v1/units/CANARY-99/position',
    headers: AMBER,
  })
  assert.equal(check.blocking.disposition, 'divert')
})

test('policy signature is checked', () => {
  assert.throws(
    () => new Detector(FLEET_POLICY, { policyHmacSecret: 'not-the-secret' }),
    /FRIENDORFOE_POLICY: .*hmac_sig/,
  )
  assert.throws(() => new Detector('not json'), /FRIENDORFOE_POLICY/)
})

test('sealing lets an authored policy load', () => {
  const policy = JSON.stringify({ policy_name: 'mine', command_routes: ['/api/ping'] })
  assert.throws(() => new Detector(policy), /sha256/)

  const sealed = sealPolicy(policy, 's3cret')
  const detector = new Detector(sealed, { policyHmacSecret: 's3cret' })
  assert.equal(detector.policyName, 'mine')
  assert.equal(detector.policySha256, JSON.parse(sealed).sha256)
  assert.equal(detector.mode, 'enforce')
})

test('replacePolicy keeps the old policy on failure', () => {
  const detector = fleet()
  const edited = FLEET_POLICY.replace('fleet-tracking-v1', 'fleet-tracking-v2')
  assert.throws(() => detector.replacePolicy(sealPolicy(edited)), /FRIENDORFOE_POLICY/)
  assert.equal(detector.policyName, 'fleet-tracking-v1')

  detector.replacePolicy(sealPolicy(edited, FLEET_SECRET))
  assert.equal(detector.policyName, 'fleet-tracking-v2')
})

test('a serialized route is held until the check ends', () => {
  const policy = sealPolicy(
    JSON.stringify({ policy_name: 'serial', serialized_routes: ['/api/credits/redeem'] }),
  )
  const detector = new Detector(policy)
  const redeem = () => detector.checkRequest({ method: 'POST', path: '/api/credits/redeem' })

  const first = redeem()
  assert.equal(first.allowed, true)
  const second = redeem()
  assert.equal(second.blocking.layer, 'race')
  assert.equal(second.blocking.disposition, 'conflict')

  first.checkResponse(200, '{}')
  const third = redeem()
  assert.equal(third.allowed, true)
  assert.equal(redeem().allowed, false)
  third.release()
  assert.equal(third.finished, true)
  assert.equal(redeem().allowed, true)
})

test('a check cannot be finished twice', () => {
  const check = fleet().checkRequest({ method: 'GET', path: '/health' })
  check.checkResponse(200)
  assert.throws(() => check.checkResponse(200), /already finished/)
  check.release()
})

test('bad arguments raise clear errors', () => {
  const detector = fleet()
  assert.throws(() => fleet({ mode: 'block' }), /mode must be/)
  assert.throws(() => fleet({ sessionCanaryKey: 'short' }), /session_canary_key/)
  assert.throws(
    () => detector.checkRequest({ method: 'GET', path: '/', headers: [['only-a-name']] }),
    /headers entries/,
  )
  assert.throws(() => detector.checkRequest({ method: 'GET' }))
  assert.throws(() => detector.checkRequest({ method: 'GET', path: '/', body: 42 }))
})

test('per-session canary key may be a string or bytes', () => {
  assert.ok(fleet({ sessionCanaryKey: 'a-key-of-sufficient-length' }))
  assert.ok(fleet({ sessionCanaryKey: Buffer.alloc(32, 7) }))
})

const STEP_UP_KEY = 'node-test-step-up-key-32-bytes!!'
const STEP_UP_POLICY = {
  policy_name: 'step-up',
  principals: { 'CERT-DISP-1': { principal_id: 'DISP-1', scope: 'N', role: 'dispatcher' } },
  identity_headers: {
    cert: ['X-Client-Cert'],
    client_class: ['X-Client-Class'],
    step_up_proof: ['X-Step-Up-Proof'],
  },
  command_routes: ['/api/pay'],
  behavioral_envelope: {
    enabled: true,
    console_only_roles: ['dispatcher'],
    non_console_client_score: 40,
    step_up_threshold: 30,
    step_up_acr_values: ['urn:example:uv'],
    step_up_proof_max_age_seconds: 90,
  },
}

// What a login service would sign for DISP-1 now, good for a minute.
const token = (claims = {}, key = STEP_UP_KEY) => {
  const now = Math.floor(Date.now() / 1000)
  const payload = { sub: 'DISP-1', acr: 'urn:example:uv', iat: now, exp: now + 60, ...claims }
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const signingInput = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(payload)}`
  const signature = crypto.createHmac('sha256', key).update(signingInput).digest('base64url')
  return `${signingInput}.${signature}`
}
const proof = (claims = {}, key = STEP_UP_KEY) => token({ fof_step_up: true, ...claims }, key)

const asDispatcher = (detector, method, path, { clientClass = 'browser', proof, body } = {}) =>
  detector.checkRequest({
    method,
    path,
    headers: {
      'x-client-cert': 'CERT-DISP-1',
      'x-client-class': clientClass,
      'x-step-up-proof': proof,
    },
    body,
    clientIp: '192.0.2.20',
  })

// A detector in which DISP-1's session already scores 40.
const suspiciousSession = (options = {}) => {
  const detector = new Detector(sealPolicy(JSON.stringify(STEP_UP_POLICY)), options)
  const read = asDispatcher(detector, 'GET', '/api/notes', { clientClass: 'non_browser' })
  assert.equal(read.allowed, true)
  read.checkResponse(200, '{}')
  return detector
}

test('a step-up surfaces with what the host needs to prompt', () => {
  const detector = suspiciousSession({ stepUpSecret: STEP_UP_KEY })

  const check = asDispatcher(detector, 'POST', '/api/notes')
  // Code that only looks at `allowed` still fails closed.
  assert.equal(check.allowed, false)
  const finding = check.blocking
  assert.equal(finding.layer, 'step_up')
  assert.equal(finding.disposition, 'step_up')
  assert.equal(finding.reason, 'step_up_required')
  assert.equal(finding.cwe, undefined)
  assert.deepEqual(finding.stepUp, {
    action: 'POST /api/notes',
    acrValues: ['urn:example:uv'],
    maxAgeSeconds: 90,
  })

  const pay = asDispatcher(detector, 'POST', '/api/pay', { body: '{"amount":5}' })
  assert.equal(pay.blocking.disposition, 'step_up')
  assert.equal(typeof pay.blocking.stepUp.challenge, 'string')
  assert.ok(pay.blocking.stepUp.challenge.length > 0)
  assert.equal(pay.blocking.stepUp.action, 'POST /api/pay')
  assert.equal(pay.blocking.detail.challenge, pay.blocking.stepUp.challenge)

  // An ordinary finding has no step-up fields.
  const refused = fleet().checkRequest({
    method: 'GET',
    path: '/api/v1/units/BIRCH-1/position',
    headers: AMBER,
  })
  assert.equal(refused.blocking.stepUp, undefined)
})

test('a retry with a valid proof passes', () => {
  const detector = suspiciousSession({ stepUpSecret: Buffer.from(STEP_UP_KEY) })
  const pay = (proof) => asDispatcher(detector, 'POST', '/api/pay', { proof, body: '{"amount":5}' })

  const { challenge } = pay().blocking.stepUp
  const refused = [
    proof(), // names no challenge
    proof({ fof_challenge: challenge }, 'some-other-key-some-other-key-32'),
    token({ fof_challenge: challenge }), // an access token: no purpose claim
  ]
  for (const candidate of refused) {
    assert.equal(pay(candidate).blocking?.disposition, 'step_up')
  }

  const bound = proof({ fof_challenge: challenge })
  const retried = pay(bound)
  assert.equal(retried.allowed, true)
  assert.equal(retried.checkResponse(200, '{}').allowed, true)
  // The approval was for one action, once.
  assert.equal(pay(bound).allowed, false)
})

test('a low-impact write passes on any valid proof', () => {
  const detector = suspiciousSession({ stepUpSecret: STEP_UP_KEY })
  assert.equal(asDispatcher(detector, 'POST', '/api/notes').allowed, false)
  assert.equal(asDispatcher(detector, 'POST', '/api/notes', { proof: proof() }).allowed, true)
})

test('no proof passes without a step-up secret', () => {
  const detector = suspiciousSession()
  const check = asDispatcher(detector, 'POST', '/api/notes', { proof: proof() })
  assert.equal(check.blocking.disposition, 'step_up')
  assert.throws(() => fleet({ stepUpSecret: '' }), /step_up_secret/)
  assert.throws(() => fleet({ stepUpSecret: 42 }))
})

test('a client that cannot be prompted is denied', () => {
  const detector = suspiciousSession({ stepUpSecret: STEP_UP_KEY })
  const check = asDispatcher(detector, 'POST', '/api/notes', { clientClass: 'non_browser' })
  const finding = check.blocking
  assert.equal(finding.layer, 'step_up')
  assert.equal(finding.disposition, 'deny')
  assert.equal(finding.reason, 'step_up_unavailable')
  assert.equal(finding.stepUp.challenge, undefined)
  assert.equal(finding.stepUp.action, 'POST /api/notes')
})

test('observing reports a step-up and holds nothing', () => {
  const detector = suspiciousSession({ mode: 'observe', stepUpSecret: STEP_UP_KEY })
  const check = asDispatcher(detector, 'POST', '/api/notes')
  assert.equal(check.allowed, true)
  const held = check.observed.filter((finding) => finding.disposition === 'step_up')
  assert.deepEqual(
    held.map((finding) => finding.reason),
    ['step_up_required'],
  )
  assert.ok(held[0].stepUp)
})

test('missing caller data isolates the exchange and a starter policy accepts ordinary lists', () => {
  const detector = new Detector(sealPolicy('{"policy_name":"starter"}'))
  const request = { method: 'GET', path: '/items' }
  const first = detector.checkRequest(request)
  assert.equal(first.ephemeralSession, true)
  assert.equal(first.checkResponse(200, '[1,2,3,4]').allowed, true)
  const second = detector.checkRequest(request)
  assert.notEqual(second.session, first.session)
  second.release()
  const tracked = detector.checkRequest({ ...request, clientIp: '192.0.2.1' })
  assert.equal(tracked.ephemeralSession, false)
  tracked.release()
})

test('the README quick start and buffered wrapper run against this addon', () => {
  const { execFileSync } = require('node:child_process')
  const cwd = path.resolve(__dirname, '..')
  const readme = fs.readFileSync(path.join(cwd, 'README.md'), 'utf8').replace(/\r\n/g, '\n')
  function run(section) {
    const code = readme.split('## ' + section + '\n')[1].split('```js\n')[1].split('```')[0]
    return execFileSync(process.execPath, ['-e', code.replace("'@rigcodeai/friendorfoe'", "'./'")], {
      cwd, encoding: 'utf8',
    }).trim()
  }
  assert.match(run('Try it'), /false sql_injection$/)
  assert.equal(run('Use'), '200 []')
})

test('published policy and finding contract', () => {
  const fixture = JSON.parse(fs.readFileSync(path.join(fixtures, 'contract-v060.json'), 'utf8'))
  for (const row of fixture.cases) {
    const detector = new Detector(JSON.stringify(fixture.policy))
    assert.equal(detector.mode, 'enforce')
    assert.equal(detector.policySha256, fixture.policy.sha256)
    const check = detector.checkRequest({
      method: 'GET', path: '/orders', query: row.query, headers: { 'X-Client-Cert': 'A' },
    })
    try {
      assert.equal(check.principalId, 'alice')
      const phase = check.allowed ? 'response' : 'request'
      const hit = check.blocking ?? check.checkResponse(200, row.response).blocking
      assert.equal(hit ? [phase, hit.layer, hit.disposition, hit.reason].join(' ') : 'allow', row.decision)
    } finally {
      check.release()
    }
  }
})
