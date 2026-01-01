import { createServer } from 'node:http'
import { Readable } from 'node:stream'

// Serves a (Request) => Response handler: with Bun.serve under Bun, with node:http under Node.js. Resolves to
// { port, close }. Both servers handle requests concurrently.
export async function serve(receive, { host, port, requestSeconds }) {
  const { Bun } = globalThis
  if (Bun) {
    const server = Bun.serve({
      hostname: host,
      port,
      fetch: receive,
      idleTimeout: Math.ceil(requestSeconds),
    })
    return { port: server.port, close: () => server.stop(true) }
  }
  // Node.js checks the deadline once per connectionsCheckingInterval, 30 s unless set.
  const server = createServer(
    { connectionsCheckingInterval: 1000 },
    async (req, res) => {
      let status = 400
      try {
        const request = new Request(new URL(req.url, 'http://127.0.0.1'), {
          method: req.method,
          headers: req.headers,
          body: ['GET', 'HEAD'].includes(req.method)
            ? null
            : Readable.toWeb(req),
          duplex: 'half',
        })
        status = (await receive(request)).status
      } catch {
        // A request the URL or Request constructor refuses gets 400.
      }
      // An answer sent before the whole body arrived (408, 413) also closes the connection.
      if (!res.headersSent)
        res.writeHead(status, req.complete ? {} : { connection: 'close' }).end()
    },
  )
  // Under Node.js, the whole request, headers and body, must arrive within requestSeconds.
  server.requestTimeout = requestSeconds * 1000
  server.headersTimeout = requestSeconds * 1000
  await new Promise((resolve) => server.listen(port, host, resolve))
  return {
    port: server.address().port,
    close: () => {
      server.closeAllConnections()
      server.close()
    },
  }
}
