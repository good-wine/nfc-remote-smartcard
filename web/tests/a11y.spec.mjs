// Test di accessibilità (axe-core) sulla webapp NFC Remote.
// Eseguire contro l'engine già in ascolto (vedi scripts/test-webapp.sh):
//   NFC_BASE=https://localhost:8443 npx playwright test tests/a11y.spec.mjs
//
// Perché: nessuno stato della UI comunica solo con testo; questo test verifica
// che non ci siano violazioni di contrasto, landmark, heading e altre regole axe
// sulle pagine servite dall'engine.

import { test, expect } from '@playwright/test';

const BASE = process.env.NFC_BASE ?? 'http://localhost:8080';

test('accessibilità: nessuna violazione axe sulla webapp scanner', async ({ page }) => {
  // La webapp è servita dall'engine su /app (o / in dev). Prova entrambe.
  let responded = false;
  for (const path of ['/app', '/']) {
    try {
      const res = await page.goto(`${BASE}${path}`, { waitUntil: 'domcontentloaded', timeout: 5000 });
      if (res?.status() && res.status() < 500) {
        responded = true;
        break;
      }
    } catch {
      // prova il path successivo
    }
  }
  if (!responded) {
    throw new Error(`Impossibile raggiungere la webapp su ${BASE}. Avvia l'engine (nfc-desktop --daemon) prima di eseguire questo test.`);
  }

  // Inietta axe-core dalla node_modules locale (nessun CDN).
  await page.addScriptTag({ path: await page.evaluate(() => import.meta.resolve?.('axe-core') ?? 'axe-core') });

  const violations = await page.evaluate(async () => {
    const results = await axe.run(document, {
      rules: {
        'color-contrast': { enabled: true },
        'page-has-heading-one': { enabled: true },
        'landmark-one-main': { enabled: true },
        'button-name': { enabled: true },
        'input-image-alt': { enabled: true },
      },
    });
    return violations;
  });

  expect(violations).toEqual([]);
});
