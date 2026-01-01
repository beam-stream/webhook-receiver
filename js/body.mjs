export const MAX_BODY_BYTES = 64 * 1024

// The raw body as a Buffer, or the status to answer: 413 over the cap, 408 past the deadline, 400 on a read error.
export async function readBody(request, seconds) {
  if (Number(request.headers.get('content-length')) > MAX_BODY_BYTES) return 413
  const reader = request.body?.getReader()
  const chunks = []
  let size = 0
  let timer
  const late = new Promise(
    (resolve) => (timer = setTimeout(resolve, seconds * 1000, 'late')),
  )
  try {
    for (
      let step;
      reader && !(step = await Promise.race([reader.read(), late])).done;
    ) {
      if (step === 'late') return 408
      size += step.value.length
      if (size > MAX_BODY_BYTES) return 413
      chunks.push(step.value)
    }
    return Buffer.concat(chunks)
  } catch {
    return 400
  } finally {
    clearTimeout(timer)
    reader?.cancel().catch(() => {})
  }
}
