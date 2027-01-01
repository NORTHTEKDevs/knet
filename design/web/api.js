// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The one-time code in the address is traded for a key; every call carries the key.
let key = sessionStorage.getItem('knet-key') || '';
let code = new URLSearchParams(location.hash.slice(1)).get('c');
if (code) history.replaceState(null, '', location.pathname);

// False: this page was opened without a code. No answer leaves the code for the next try.
export async function hello() {
  if (!code) return !!key;
  try {
    key = (await call('POST', 'hello', { code })).key;
    sessionStorage.setItem('knet-key', key);
  } catch (e) {
    if (!(e instanceof Refused && key)) throw e;
  }
  code = '';
  return true;
}

export class Refused extends Error {}

export async function call(method, path, body, limit = 15000) {
  let res, data;
  try {
    res = await fetch('/api/' + path, {
      method,
      headers: { 'X-Knet-Key': key, ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(limit),
    });
    data = await res.json();
  } catch {
    throw new Error('knet did not answer. Check that it is still running.');
  }
  if (res.ok) return data;
  const E = res.status === 401 || res.status === 403 ? Refused : Error;
  // said: the sentence is knet's own, not ours.
  throw Object.assign(new E(data?.error || 'That did not work. Try again.'), { said: !!data?.error, needs: data?.needs });
}
