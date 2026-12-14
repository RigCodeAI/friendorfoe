'use strict'

// Mount express.raw({type: () => true, inflate: false, limit}) first.
// The callback receives no response object and cannot send unchecked bytes.
function checkedJson(detector, identity, handler, { limit = 65536, report = () => {} } = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1) throw new RangeError('Invalid byte limit')
  return async function checked(req, res, next) {
    let check
    const abort = new AbortController()
    const cancel = () => abort.abort()
    res.once('close', cancel)
    try {
      res.set('Cache-Control', 'private, no-store')
      const trusted = identity(res.locals)
      if (!trusted) return res.status(401).end()
      for (const name of ['x-http-method-override', 'x-method-override', 'x-http-method']) {
        if (req.get(name) !== undefined) return res.status(400).end()
      }
      if (req.get('content-encoding') && req.get('content-encoding').toLowerCase() !== 'identity') {
        return res.status(415).end()
      }
      const body = req.body
      if (body === undefined && (req.get('transfer-encoding') || Number(req.get('content-length')) > 0)) {
        return res.status(400).end()
      }
      if (body !== undefined && !Buffer.isBuffer(body)) return res.status(415).end()
      if (body !== undefined && Buffer.byteLength(body) > limit) return res.status(413).end()
      const [rawPath, ...rest] = req.originalUrl.split('?')
      if (/%2f|%5c/i.test(rawPath)) return res.status(400).end()
      let path
      try { path = decodeURIComponent(rawPath) } catch { return res.status(400).end() }
      const digest = detector.policySha256
      const query = rest.join('?')
      check = detector.checkRequest({
        method: req.method, path, query, body,
        clientIp: req.socket.remoteAddress,
        headers: { ...trusted, 'Content-Type': req.get('content-type') },
      })
      if (!check.principalId) return res.status(401).end()
      function refused(phase, result) {
        for (const f of result.observed) report(phase, f.reason)
        if (result.allowed) return false
        report(phase, result.blocking.reason)
        res.status(result.blocking.disposition === 'conflict' ? 409 : 403).end()
        return true
      }
      if (refused('request', check)) return
      const value = await handler({ principalId: check.principalId, body, query,
        params: req.params, signal: abort.signal })
      if (abort.signal.aborted) return
      if (detector.policySha256 !== digest) return res.status(409).end()
      const output = Buffer.from(JSON.stringify(value))
      if (output.length > limit) return res.status(502).end()
      const response = check.checkResponse(200, output)
      if (refused('response', response)) return
      const bytes = response.body ?? output
      if (bytes.length > limit) return res.status(502).end()
      res.status(200).type('json').end(bytes)
    } catch (error) {
      if (!abort.signal.aborted) next(error)
    } finally {
      res.off('close', cancel)
      check?.release()
    }
  }
}
module.exports = { checkedJson }
