// SAML bindings: HTTP-POST carries base64 XML in a form field; HTTP-Redirect
// carries raw-deflated, base64 XML in a query parameter. Compression streams
// exist in browsers and in Node, so this runs in both.

import { base64ToBytes, bytesToBase64, fromUtf8, utf8 } from "../util/bytes.ts";

export function encodePost(xml: string): string {
  return bytesToBase64(utf8(xml));
}

export function decodePost(b64: string): string {
  return fromUtf8(base64ToBytes(b64));
}

async function pipe(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const body = new Blob([bytes as BlobPart]).stream().pipeThrough(stream as unknown as ReadableWritablePair<Uint8Array, Uint8Array>);
  return new Uint8Array(await new Response(body).arrayBuffer());
}

export async function encodeRedirect(xml: string): Promise<string> {
  return bytesToBase64(await pipe(utf8(xml), new CompressionStream("deflate-raw")));
}

export async function decodeRedirect(param: string): Promise<string> {
  return fromUtf8(await pipe(base64ToBytes(param), new DecompressionStream("deflate-raw")));
}
