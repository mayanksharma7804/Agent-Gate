const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1080, height: 1350 }, deviceScaleFactor: 1 });
  for (const f of ['1_cover','2_demo','3_results','4_soc']) {
    await p.goto('file://' + process.cwd() + '/' + f + '.html');
    await p.waitForTimeout(300);
    await p.screenshot({ path: f + '.png' });
  }
  await b.close();
})();
