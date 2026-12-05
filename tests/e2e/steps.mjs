// SPDX-License-Identifier: AGPL-3.0-only
// Steps through the app's screens, shared by the browser tests.
import { expect } from '@playwright/test';

/// Back to the conversation list, from any screen.
export async function home(page) {
  while (!(await page.locator('.home-brand').isVisible())) await page.click('[data-action=back]');
}

/// Sets up a new identity on a fresh page (optionally opened from a link).
export async function createIdentity(page, url, name = '') {
  await page.goto(url);
  await page.click('[data-step=create]');
  if (name) await page.fill('#dname', name);
  await page.click('[data-action=create-setup]');
  await expect(page.locator('.home-brand').or(page.locator('h1', { hasText: 'invited' }))).toBeVisible();
}

export async function paste(page, link) {
  await home(page);
  await page.click('[data-go=paste]');
  await page.fill('#pasted', link);
  await page.click('[data-action=use-pasted]');
}

/// Creates a contact invite and returns its link.
export async function invite(page, note) {
  await home(page);
  await page.click('[data-go=invite]');
  await page.fill('#note', note);
  await page.click('[data-action=make-invite]');
  const link = await page.locator('#invlink').inputValue();
  await home(page);
  return link;
}

export async function accept(page, name) {
  await page.fill('#cname', name);
  await page.click('[data-action=accept-invite]');
}

export async function openConv(page, title) {
  await home(page);
  await page.locator('.conv-item').filter({ has: page.locator('.ci-title', { hasText: new RegExp(`^${title}$`) }) }).click();
}

export async function sendText(page, text) {
  await page.fill('#compose', text);
  await page.press('#compose', 'Enter');
}

/// Opens a Settings sub-screen: profile, security, devices, prefs or hubs.
export async function settings(page, sub) {
  await home(page);
  await page.click('[data-go=settings]');
  await page.click(`[data-go=${sub}]`);
}
