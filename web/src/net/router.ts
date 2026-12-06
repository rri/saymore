// SPDX-License-Identifier: AGPL-3.0-only
// Module net/router — the registry of frame handlers. A leaf (no runtime imports), so modules
// can register at load time whatever order modules are evaluated in.
//
// Spec: `handle(type, fn)` appends a handler; `handlersFor(type)` lists them in registration
// order. Tests: tests/unit/domain.test.mjs.

import type { Frame } from '../proto/frame.ts';
import type { HubConn } from './hubconn.ts';

export type Handler = (c: HubConn, f: Frame, consumed: boolean) => void | Promise<void>;
const handlers = new Map<number, Handler[]>();

export function handle(type: number, fn: Handler): void {
  handlers.set(type, [...(handlers.get(type) ?? []), fn]);
}
export const handlersFor = (type: number): Handler[] => handlers.get(type) ?? [];
