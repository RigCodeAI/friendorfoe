'use strict'

const express = require('express')
const { Detector, sealPolicy } = require('@rigcodeai/friendorfoe')

const principals = {
  north: { principal_id: 'alice', scope: 'north', max_rows: 2 },
  south: { principal_id: 'bob', scope: 'south', max_rows: 2 },
}
const policy = sealPolicy(JSON.stringify({
  policy_name: 'unit-status',
  principals,
  scope_route_prefix: '/units/',
  scope_route_suffix: '/status',
  resource_scopes: { 'NORTH-1': 'north', 'SOUTH-1': 'south' },
  serialized_routes: ['/notes'],
}))

// Wrap a JSON handler that returns a value and never writes to res directly.
function checked(detector, handler, report) {
  return async (req, res) => {
    // Only the authentication middleware supplies identity. Never copy client
    // certificate or forwarding headers directly from the incoming request.
    const principal = res.locals.principal
    res.set('Cache-Control', 'private, no-store')
    if (!Object.hasOwn(principals, principal)) return res.sendStatus(401)
    const check = detector.checkRequest({
      method: req.method,
      path: req.path,
      query: req.originalUrl.split('?').slice(1).join('?'),
      clientIp: req.socket.remoteAddress,
      headers: { 'X-Client-Cert': principal, 'Content-Type': req.get('content-type') },
      body: req.body,
    })
    try {
      for (const finding of check.observed) report('request', finding.reason)
      if (!check.allowed) {
        report('request', check.blocking.reason)
        return res.sendStatus(check.blocking.disposition === 'conflict' ? 409 : 403)
      }

      const body = Buffer.from(JSON.stringify(await handler(req)))
      if (body.length > 65536) return res.sendStatus(502)
      const response = check.checkResponse(200, body)
      for (const finding of response.observed) report('response', finding.reason)
      if (!response.allowed) {
        report('response', response.blocking.reason)
        return res.sendStatus(403)
      }
      return res.type('json').send(response.body ?? body)
    } finally {
      check.release()
    }
  }
}

function createApp({
  mode = 'observe',
  // Loopback demo. Replace with the authenticated principal from your app.
  principal = () => 'north',
  report = console.info,
  saveNote = () => ({ saved: true }),
} = {}) {
  const detector = new Detector(policy, { mode })
  const app = express()
  app.use((req, res, next) => {
    res.locals.principal = principal(req)
    next()
  })
  app.use(express.raw({ type: () => true, limit: 65536, inflate: false }))
  app.get('/units/:unit/status', checked(detector, req => ({ unit: req.params.unit }), report))
  app.get('/summary', checked(detector, () => [1, 2, 3], report))
  app.post('/notes', checked(detector, saveNote, report))
  return app
}

module.exports = { createApp }

if (require.main === module) {
  const app = createApp({ mode: process.env.FRIENDORFOE_MODE ?? 'observe' })
  app.listen(3000, '127.0.0.1')
}
