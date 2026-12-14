'use strict'

const assert = require('node:assert/strict')
const { once } = require('node:events')
const { test } = require('node:test')
const { createApp } = require('./app')

async function start(t, options = {}) {
  const events = []
  const app = createApp({ ...options, report: (...event) => events.push(event) })
  app.set('env', 'test')
  const server = app.listen(0, '127.0.0.1')
  t.after(() => server.close())
  await once(server, 'listening')
  const request = (path, init) => fetch(`http://127.0.0.1:${server.address().port}${path}`, init)
  return { events, request }
}

test('observe reports both phases and delivers responses', async t => {
  const { request, events } = await start(t)
  assert.deepEqual(await (await request('/units/NORTH-1/status')).json(), { unit: 'NORTH-1' })
  assert.equal((await request('/units/SOUTH-1/status')).status, 200)
  assert.deepEqual(await (await request('/summary')).json(), [1, 2, 3])
  assert.deepEqual(events, [
    ['request', 'resource_scope_violation'],
    ['response', 'row_cap_exceeded'],
  ])
})

test('enforcement trusts the host and isolates sessions on a shared connection', async t => {
  let identity = 'north'
  const { request, events } = await start(t, { mode: 'enforce', principal: () => identity })
  assert.equal((await request('/units/NORTH-1/status')).status, 200)
  assert.equal((await request('/units/SOUTH-1/status', { headers: { 'X-Client-Cert': 'south' } })).status, 403)
  const summary = await request('/summary')
  assert.equal(summary.status, 403)
  assert.equal((await summary.text()).includes('[1,2,3]'), false)
  assert.equal((await request('/units/NORTH-1/status')).status, 403)
  assert.deepEqual(events.at(-1), ['request', 'sticky_session_shunt'])
  identity = 'south'
  assert.equal((await request('/units/SOUTH-1/status')).status, 200)
  identity = null
  assert.equal((await request('/summary')).status, 401)
})

test('serialized write is released on failure and large bodies never reach the handler', async t => {
  let calls = 0
  const { request } = await start(t, {
    mode: 'enforce',
    saveNote: async req => {
      if (++calls === 1) throw new Error('upstream unavailable')
      return { size: req.body.length }
    },
  })
  const post = body => request('/notes', { method: 'POST', body })
  assert.equal((await post('note')).status, 500)
  assert.deepEqual(await (await post('note')).json(), { size: 4 })
  assert.equal((await post('x'.repeat(65537))).status, 413)
  assert.equal(calls, 2)
})

test('packaged JSON middleware buffers results and observes live policy changes', async t => {
  const express = require('express')
  const { Detector, sealPolicy } = require('@rigcodeai/friendorfoe')
  const { checkedJson } = require('@rigcodeai/friendorfoe/express')
  const makePolicy = maxRows => sealPolicy(JSON.stringify({
    policy_name: 'orders', serialized_routes: ['/orders'],
    principals: { A: { principal_id: 'alice', scope: 'north', max_rows: maxRows } },
  }))
  const detector = new Detector(makePolicy(2))
  const app = express()
  app.use(express.raw({ type: () => true, inflate: false, limit: 64 }))
  app.use((req, res, next) => { res.locals.actor = 'A'; next() })
  app.post('/orders', checkedJson(detector, locals => ({ 'X-Client-Cert': locals.actor }),
    ({ principalId, body }) => {
      assert.equal(principalId, 'alice')
      return body.toString() === 'large' ? 'x'.repeat(100) : [1, 2]
    }, { limit: 64 }))
  const server = app.listen(0, '127.0.0.1')
  t.after(() => server.close())
  await once(server, 'listening')
  const send = (body, extra = {}) => fetch(`http://127.0.0.1:${server.address().port}/orders`, {
    method: 'POST', body, headers: { 'X-Client-Cert': 'imposter', ...extra },
  })
  for (const name of ['X-HTTP-Method-Override', 'X-Method-Override', 'X-HTTP-Method']) {
    assert.equal((await send('ok', { [name]: 'DELETE' })).status, 400)
  }
  assert.equal((await send('large')).status, 502)
  assert.deepEqual(await (await send('ok')).json(), [1, 2])
  detector.replacePolicy(makePolicy(1))
  const denied = await send('ok')
  assert.equal(denied.status, 403)
  assert.equal(await denied.text(), '')
})

test('only bounded raw buffers reach the detector', async () => {
  const { EventEmitter } = require('node:events')
  const { checkedJson } = require('@rigcodeai/friendorfoe/express')
  const route = checkedJson({ checkRequest: assert.fail }, () => ({}), assert.fail, { limit: 4 })
  const res = Object.assign(new EventEmitter(), {
    set() {}, status(code) { return { end: () => code } },
  })
  const send = body => route({ body, get() {} }, res, assert.fail)
  for (const value of ['text', [], { length: 1 }]) {
    assert.equal(await send(value), 415)
  }
  assert.equal(await send(Buffer.from('abcde')), 413)
})

test('a cancelled handler releases its serialized lease after it settles', async () => {
  const { EventEmitter } = require('node:events')
  const { Detector, sealPolicy } = require('@rigcodeai/friendorfoe')
  const { checkedJson } = require('@rigcodeai/friendorfoe/express')
  const detector = new Detector(sealPolicy(JSON.stringify({
    policy_name: 'notes', serialized_routes: ['/notes'],
    principals: { A: { principal_id: 'alice', scope: 'north' } },
  })))
  const res = Object.assign(new EventEmitter(), { set() {}, locals: {} })
  const req = { originalUrl: '/notes', method: 'POST', socket: {}, get() {} }
  const route = checkedJson(detector, () => ({ 'X-Client-Cert': 'A' }), async ({ signal }) => {
    res.emit('close')
    assert.equal(signal.aborted, true)
  })
  await route(req, res, assert.fail)
  const check = detector.checkRequest({
    path: '/notes', method: 'POST', headers: { 'X-Client-Cert': 'A' },
  })
  try { assert.equal(check.allowed, true) } finally { check.release() }
})
