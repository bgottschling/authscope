// XML for SAML: one parser (xmldom) in browsers and Node alike, registered
// with xmldsigjs for signatures, and a hard rule before any parsing: no
// DOCTYPE. A DTD is where external entities (XXE) and entity expansion bombs
// live, and SAML never needs one.

import { DOMImplementation, DOMParser, XMLSerializer, onErrorStopParsing } from "@xmldom/xmldom";
import * as xmldsig from "xmldsigjs";

export const NS = {
  samlp: "urn:oasis:names:tc:SAML:2.0:protocol",
  saml: "urn:oasis:names:tc:SAML:2.0:assertion",
  ds: "http://www.w3.org/2000/09/xmldsig#",
  md: "urn:oasis:names:tc:SAML:2.0:metadata",
} as const;

let registered = false;

/** Registers the parser and WebCrypto with xmldsigjs, once. */
export function xmlSetup(): void {
  if (registered) return;
  xmldsig.setNodeDependencies({ DOMParser, XMLSerializer, DOMImplementation } as unknown as Parameters<typeof xmldsig.setNodeDependencies>[0]);
  xmldsig.Application.setEngine("WebCrypto", globalThis.crypto);
  registered = true;
}

export class DoctypeRefused extends Error {
  constructor() {
    super("the message has a DOCTYPE: refused before parsing (no DTDs, so no external entities)");
    this.name = "DoctypeRefused";
  }
}

/** Parses XML, refusing any DOCTYPE or entity declaration before the parser sees it. */
export function parseXml(text: string): Document {
  if (/<!DOCTYPE|<!ENTITY/i.test(text)) throw new DoctypeRefused();
  xmlSetup();
  return new DOMParser({ onError: onErrorStopParsing }).parseFromString(text, "text/xml") as unknown as Document;
}

export function serialize(node: Node): string {
  return new XMLSerializer().serializeToString(node as never);
}

/** The first child element with this namespace and local name. */
export function child(el: Element | undefined, ns: string, local: string): Element | undefined {
  if (!el) return undefined;
  for (let n = el.firstChild; n; n = n.nextSibling) {
    if (n.nodeType === 1 && (n as Element).namespaceURI === ns && (n as Element).localName === local) return n as Element;
  }
  return undefined;
}

export function children(el: Element | undefined, ns: string, local: string): Element[] {
  const out: Element[] = [];
  if (!el) return out;
  for (let n = el.firstChild; n; n = n.nextSibling) {
    if (n.nodeType === 1 && (n as Element).namespaceURI === ns && (n as Element).localName === local) out.push(n as Element);
  }
  return out;
}

export function descendants(root: Document | Element, ns: string, local: string): Element[] {
  return Array.from(root.getElementsByTagNameNS(ns, local) as unknown as ArrayLike<Element>);
}

export const xmlEscape = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]!);
