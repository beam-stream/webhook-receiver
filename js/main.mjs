import { createReceiver, REQUEST_SECONDS } from './receiver.mjs'
import { serve } from './serve.mjs'

// The signing secret comes from the environment and is never logged.
const secret = process.env.BEAM_WEBHOOK_SECRET
if (!secret) {
  console.error('Set BEAM_WEBHOOK_SECRET.')
  process.exit(1)
}
const host = process.env.HOST ?? '127.0.0.1'
const port = Number(process.env.PORT ?? 8080)

// Your work goes here. BEAM waits 10 seconds for the answer, so hand anything slow to a queue.
async function handle(event) {
  console.log(`Received ${event.type}`)
}

const server = await serve(createReceiver({ secret, handle }), {
  host,
  port,
  requestSeconds: REQUEST_SECONDS,
})
console.log(`Listening on ${host}:${server.port}`)
