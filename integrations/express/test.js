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
