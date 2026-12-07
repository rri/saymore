// SPDX-License-Identifier: AGPL-3.0-only
// Steps through the app's screens, shared by the browser tests.
import { expect } from '@playwright/test';

/// Back to the conversation list, from any screen.
export async function home(page) {
  await expect(page.locator('.home-brand').or(page.locator('[data-action=back]').first())).toBeVisible();
  for (let i = 0; !(await page.locator('.home-brand').isVisible()); i++) {
    if (i > 8 || !(await page.locator('[data-action=back]').isVisible())) throw new Error(`no way back to the conversations from: ${await page.locator('h1').allTextContents()}`);
    await page.click('[data-action=back]', { timeout: 10_000 }).catch(async (e) => {
      // The screen may have closed by itself (its task done) between the look and the click.
      if (await page.locator('.home-brand').isVisible()) return;
      throw new Error(`${e.message}\n${(await page.locator('#app').innerHTML()).slice(0, 3000)}`);
    });
  }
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
  // Paste a link lives on the camera screen.
  await page.click('[data-go=camera]');
  await page.click('[data-go=paste]');
  await page.fill('#pasted', link);
  await page.click('[data-action=use-pasted]');
}

/// Creates a contact invite and returns its link.
/// An invite link from `page`; `share: false` unticks "Share my hub with them" (on by default).
export async function invite(page, note, { share = true } = {}) {
  await home(page);
  await page.click('[data-go=invite]');
  await page.fill('#note', note);
  if (!share && (await page.locator('input[data-action=invite-share]').count())) await page.uncheck('input[data-action=invite-share]');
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

/// Opens an Options sub-screen: profile, security, devices, prefs or hubs.
export async function settings(page, sub) {
  await home(page);
  await page.click('[data-go=settings]');
  await page.click(`[data-go=${sub}]`);
}

/// Answers a notice (F4) by its button: "Suspend", "Delete", "Cancel", "Dismiss"… `about`: text
/// of the notice, where several are showing; the newest otherwise.
export async function answer(page, label, about = '') {
  await page.locator('.notice', { hasText: about }).locator('button[data-action=notice]', { hasText: new RegExp(`^${label}$`) }).last().click();
}
