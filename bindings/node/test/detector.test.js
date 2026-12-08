// The Node binding end to end, against the fleet fixture policy.
'use strict'

const assert = require('node:assert/strict')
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
