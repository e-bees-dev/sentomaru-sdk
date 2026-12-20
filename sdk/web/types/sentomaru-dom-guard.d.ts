// Types of @ebees/sentomaru-web/dom-guard, issue #621. Checked by `npm run check:types` (tsc --strict).

export type DomViolationKind =
  | 'unauthorized_script_origin'
  | 'unauthorized_inline_script'
  | 'unauthorized_iframe_origin'
  | 'unauthorized_form_action'
  | 'unauthorized_link_origin'
  | 'unauthorized_egress_origin'
  | 'unauthorized_iframe_srcdoc'
  | 'unauthorized_object_origin'
  | 'unauthorized_embed_origin';

export interface DomViolation {
  kind: DomViolationKind;
  /** 'NETWORK' is an outbound request (fetch, beacon, XHR, Image src, WebSocket, EventSource); 'BUTTON' and 'INPUT' carry formaction. */
  tag: 'SCRIPT' | 'IFRAME' | 'FORM' | 'LINK' | 'OBJECT' | 'EMBED' | 'BUTTON' | 'INPUT' | 'NETWORK';
  origin: string;
}

export interface ObservedDomViolation extends DomViolation {
  /** ISO 8601. */
  observedAt: string;
}

export interface OriginOptions {
  allowedOrigins?: Iterable<string> | Set<string>;
  selfOrigin?: string;
}

export declare function inspectDomNode(node: unknown, options?: OriginOptions & { allowInlineScripts?: boolean }): DomViolation | null;

export declare function inspectOutboundUrl(rawUrl: string, options?: OriginOptions): DomViolation | null;

export interface DomGuard {
  readonly violations: ObservedDomViolation[];
  auditUrl(rawUrl: string): DomViolation | null;
  scanNode(node: unknown): void;
  stop(): void;
}

export declare function createDomGuard(options?: {
  root?: Node | null;
  allowedOrigins?: readonly string[];
  selfOrigin?: string;
  allowInlineScripts?: boolean;
  onViolation?: (violation: ObservedDomViolation) => void;
  watchNetwork?: boolean;
  networkTarget?: unknown;
  MutationObserverImpl?: typeof MutationObserver;
}): DomGuard;
