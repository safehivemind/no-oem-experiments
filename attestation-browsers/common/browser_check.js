// Headless browser check for one attestation-browser page (file://, no network).
// NODE_PATH=<dir holding playwright-core> node common/browser_check.js <platform>/index.html <out-dir> <prefix>
// Needs playwright-core and a Chrome at $CHROME (default /usr/bin/google-chrome); installs nothing.
// At 1440 and 390 px: screenshots at load, then clicks every annotated line (checking the heading and
// that neither the page nor the note panel overflows), the first fold on the page, keyboard selection of
// the first annotated default selection, and the first relation link in the model; verifies local link
// targets exist (sibling pages included); writes <prefix>-results.json and screenshots. At 390 px it also
// runs the reading journey: for the first, first manufacturer-colored, mid-longest-object, and last annotated
// rows it selects the row, uses "Read annotation" to reach the note, checks its pinned source link target,
// returns with "Back to selected field", and reselects; then the same by keyboard, a fold toggle, and a
// relation link. At 1440 it checks that selection neither scrolls, moves focus, nor shows the mobile controls.
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { chromium } = require('playwright-core');

const args = process.argv.slice(2);
const [pagePath, outDir, prefix] = args.map((x, i) => i < 2 ? path.resolve(x) : x);
const model = JSON.parse(fs.readFileSync(pagePath, 'utf8').match(/<script type="application\/json" id="model">([\s\S]*?)<\/script>/)[1]);
const pageDir = path.dirname(pagePath);

(async () => {
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME || '/usr/bin/google-chrome', args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  const results = {};
  try {
    for (const width of [1440, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 }, deviceScaleFactor: 1 });
      const errors = [], external = [];
      page.on('pageerror', e => errors.push(e.message));
      page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
      page.on('request', r => { if (!r.url().startsWith('file://') && !r.url().startsWith('data:')) external.push(r.url()); });
      await page.goto(pathToFileURL(pagePath).href);
      const r = { errors, external, screenshots: [] };
      const shot = async (name, fn) => { const f = `${prefix}-${width}-${name}.png`; await fn(path.join(outDir, f)); r.screenshots.push(f); };
      r.loadScrollY = await page.evaluate(() => window.scrollY);
      r.loadJumpHidden = await page.locator('.jump').isHidden();
      await shot('full', f => page.screenshot({ path: f, fullPage: true }));
      await shot('top', f => page.screenshot({ path: f }));
      r.figureLoaded = await page.locator('.paper-figure img').evaluate(i => i.complete && i.naturalWidth > 0);
      r.objects = await page.locator('.object-layout').count();
      r.treeLines = await page.locator('.tree-line[data-path]').count();
      r.annotationMismatches = [];
      r.overflowAfterSelect = [];
      const pick = (id, p) => page.locator(`.object-layout[data-object="${id}"] .tree-line[data-path="${p.replace(/"/g, '\\"')}"] button.pick`).first();
      let clicked = 0;
      for (const o of model.objects) {
        const layout = page.locator(`.object-layout[data-object="${o.id}"]`);
        for (const [p, a] of Object.entries(o.annotations)) {
          await pick(o.id, p).click();
          const h = await layout.locator('.inspector h3').innerText();
          if (h !== a.name) r.annotationMismatches.push(`${o.id}:${p} -> ${h}`);
          const over = await layout.locator('.inspector').evaluate((ins, w) => {
            const right = ins.getBoundingClientRect().right + 1;
            const wide = [...ins.querySelectorAll('*')].filter(e => e.getBoundingClientRect().right > right).map(e => e.className || e.tagName);
            return { page: document.documentElement.scrollWidth > w, note: ins.scrollWidth > ins.clientWidth || wide.length > 0, wide: wide.slice(0, 3) };
          }, width);
          if (over.page || over.note) r.overflowAfterSelect.push(`${o.id}:${p} page=${over.page} note=${JSON.stringify(over.wide)}`);
          clicked++;
        }
      }
      r.annotationsClicked = clicked;
      const state = () => page.evaluate(() => {
        const vis = e => { if (!e) return null; const b = e.getBoundingClientRect(); return b.height > 0 && b.top >= 0 && b.top < innerHeight - 64 && b.bottom > 0; };
        const sel = document.activeElement, line = document.querySelector('.tree-line.selected');
        return { y: window.scrollY, jump: !document.querySelector('.jump').hidden && getComputedStyle(document.querySelector('.jump')).display !== 'none',
          jumpText: document.querySelector('.jump').textContent, focus: sel.tagName + '.' + sel.className, focusPath: sel.closest('.tree-line')?.dataset.path ?? null };
      });
      const noteState = (id, p) => page.evaluate(([id, p]) => {
        const lay = document.querySelector(`.object-layout[data-object="${id}"]`), ins = lay.querySelector('.inspector'), h = ins.querySelector('h3');
        const line = [...lay.querySelectorAll('.tree-line[data-path]')].find(l => l.dataset.path === p);
        const inView = e => { const b = e.getBoundingClientRect(); return b.top >= 0 && b.bottom <= innerHeight; };
        return { heading: h.textContent, noteInView: inView(h), lineInView: inView(line), selected: line.classList.contains('selected'),
          headingFocused: document.activeElement === h, pickFocused: document.activeElement === line.querySelector('button.pick'),
          sources: [...ins.querySelectorAll('.doc-quote a.source-link')].map(a => a.getAttribute('href')).filter(h => !/^https?:/.test(h)) };
      }, [id, p]);
      if (width <= 800) {
        const rows = model.objects.flatMap(o => Object.entries(o.annotations).map(([p, a]) => ({ o, p, a })));
        const order = await page.locator('.tree-line[data-path]').evaluateAll(ls => ls.map(l => l.closest('.object-layout').dataset.object + '\u0000' + l.dataset.path));
        rows.sort((x, y) => order.indexOf(x.o.id + '\u0000' + x.p) - order.indexOf(y.o.id + '\u0000' + y.p));
        const longest = model.objects.reduce((x, y) => order.filter(k => k.startsWith(y.id + '\u0000')).length > order.filter(k => k.startsWith(x.id + '\u0000')).length ? y : x);
        const inLongest = order.filter(k => k.startsWith(longest.id + '\u0000')), mid = inLongest[inLongest.length >> 1];
        const deepest = rows.filter(x => x.o === longest).reduce((x, y) => Math.abs(order.indexOf(longest.id + '\u0000' + y.p) - order.indexOf(mid)) < Math.abs(order.indexOf(longest.id + '\u0000' + x.p) - order.indexOf(mid)) ? y : x);
        const picks = [['first', rows[0]], ['manufacturer', rows.find(x => x.a.authority === 'manufacturer')],
          ['deep', deepest], ['last', rows[rows.length - 1]]]
          .filter(([, x], i, all) => x && all.findIndex(([, y]) => y === x) === i);
        r.journey = [];
        for (const [name, { o, p, a }] of picks) {
          const j = { name, field: `${o.id}:${p}`, expect: a.name };
          await pick(o.id, p).evaluate(b => b.closest('.tree-line').scrollIntoView({ block: 'center', behavior: 'instant' }));
          await pick(o.id, p).click();
          const before = await noteState(o.id, p), sb = await state();
          j.selectedInView = before.lineInView; j.noteAlreadyVisible = before.noteInView; j.jumpShown = sb.jump; j.jumpText = sb.jumpText;
          await shot(`journey-${name}-selected`, f => page.screenshot({ path: f }));
          if (sb.jump) {
            await page.locator('.jump').click();
          }
          const at = await noteState(o.id, p);
          j.noteReached = at.noteInView && at.heading === a.name; j.noteFocused = sb.jump ? at.headingFocused : 'note already visible';
          j.jumpHiddenAtNote = !(await state()).jump;
          await shot(`journey-${name}-note`, f => page.screenshot({ path: f }));
          j.sourceTargets = at.sources.length ? at.sources.every(h => fs.existsSync(path.join(pageDir, h.split('#')[0]))) : 'no packaged source link';
          await page.locator(`.object-layout[data-object="${o.id}"] .inspector .back`).click();
          const back = await noteState(o.id, p);
          j.returned = back.lineInView && back.selected && back.pickFocused && back.heading === a.name;
          await shot(`journey-${name}-returned`, f => page.screenshot({ path: f }));
          await pick(o.id, p).click();
          const again = await noteState(o.id, p), sa = await state();
          j.reselect = again.selected && again.heading === a.name && (sa.jump || again.noteInView);
          j.ok = j.selectedInView && (j.jumpShown || j.noteAlreadyVisible) && j.noteReached && j.noteFocused !== false && j.jumpHiddenAtNote && j.sourceTargets !== false && j.returned && j.reselect;
          r.journey.push(j);
        }
        const { o, p, a } = picks[r.journey.findIndex(j => j.jumpShown)]?.[1] ?? picks[0][1];
        await pick(o.id, p).evaluate(b => b.closest('.tree-line').scrollIntoView({ block: 'center', behavior: 'instant' }));
        await pick(o.id, p).focus();
        await page.keyboard.press('Enter');
        const k = { field: `${o.id}:${p}` };
        let tabs = 0;
        while ((await state()).focus !== 'BUTTON.jump' && tabs < 3) { await page.keyboard.press('Tab'); tabs++; }
        k.tabsToJump = tabs;
        if ((await state()).focus !== 'BUTTON.jump') throw new Error(`keyboard: jump control not reached from ${k.field}: ${JSON.stringify(await state())}`);
        await page.keyboard.press('Enter');
        const kn = await noteState(o.id, p);
        k.noteReached = kn.noteInView && kn.headingFocused && kn.heading === a.name;
        await page.keyboard.press('Shift+Tab');
        k.backFocused = (await state()).focus === 'BUTTON.back';
        if (!k.backFocused) throw new Error(`keyboard: Shift+Tab from the note heading did not reach Back: ${JSON.stringify(await state())}`);
        await page.keyboard.press('Enter');
        const kb2 = await noteState(o.id, p);
        k.returned = kb2.lineInView && kb2.pickFocused && kb2.selected;
        const f = page.locator(`.object-layout[data-object="${o.id}"] .fold`).first();
        if (await f.count()) { await f.click(); await f.click(); k.foldKeepsSelection = (await noteState(o.id, p)).selected && (await noteState(o.id, p)).heading === a.name; }
        else k.foldKeepsSelection = 'no fold in object';
        k.ok = tabs < 3 && k.noteReached && k.backFocused && k.returned && k.foldKeepsSelection !== false;
        r.keyboardJourney = k;
        const rel = model.objects.flatMap(o => Object.entries(o.annotations).filter(([, a]) => a.links?.length).map(([p, a]) => ({ o, p, a })))[0];
        if (rel) {
          const t = rel.a.links[0], tobj = model.objects.find(x => x.id === t.object), tp = t.path ?? tobj.select;
          await pick(rel.o.id, rel.p).click();
          if ((await state()).jump) await page.locator('.jump').click();
          await page.locator(`.object-layout[data-object="${rel.o.id}"] .inspector a.relation`).first().click();
          await page.waitForFunction(id => Math.abs(document.getElementById('obj-' + id).getBoundingClientRect().top) < 40, t.object, { timeout: 5000 });
          const rs = await state(), expect = tobj.annotations[tp]?.name ?? null;
          if (rs.jump) await page.locator('.jump').click();
          const rn = await noteState(t.object, tp);
          r.relationJourney = { from: `${rel.o.id}:${rel.p}`, to: `${t.object}:${tp}`, jumpShown: rs.jump, noteReached: rn.noteInView && (expect === null || rn.heading === expect) };
          await page.locator(`.object-layout[data-object="${t.object}"] .inspector .back`).click();
          const rb = await noteState(t.object, tp);
          r.relationJourney.returned = rb.lineInView && rb.selected;
          r.relationJourney.ok = r.relationJourney.noteReached && r.relationJourney.returned;
        } else r.relationJourney = { ok: false, note: 'no relation link' };
      } else {
        const { o, p } = model.objects.flatMap(o => Object.keys(o.annotations).map(p => ({ o, p })))[0];
        await pick(o.id, p).scrollIntoViewIfNeeded();
        const y0 = await page.evaluate(() => window.scrollY);
        await pick(o.id, p).click();
        const d = await state();
        r.desktopSelect = { field: `${o.id}:${p}`, scrolled: d.y !== y0, focusPath: d.focusPath, jumpShown: d.jump,
          backShown: await page.locator('.inspector .back').first().isVisible() };
        r.desktopSelect.ok = !r.desktopSelect.scrolled && d.focusPath === p && !d.jump && !r.desktopSelect.backShown;
      }
      const fold = page.locator('.fold').first();
      if (await fold.count()) {
        const scalar = fold.locator('xpath=preceding-sibling::button[1]//span[contains(@class,"scalar")]');
        await fold.click();
        const expanded = !(await scalar.getAttribute('class')).includes('long');
        await fold.click();
        r.foldToggles = expanded && (await scalar.getAttribute('class')).includes('long');
      } else {
        r.foldToggles = 'no foldable value on page';
      }
      const kb = model.objects.find(o => o.annotations[o.select]);
      if (kb) {
        await pick(kb.id, kb.select).focus();
        await page.keyboard.press('Enter');
        r.keyboardSelect = (await page.locator(`.object-layout[data-object="${kb.id}"] .inspector h3`).innerText()) === kb.annotations[kb.select].name;
      } else {
        r.keyboardSelect = false;
        r.keyboardNote = 'no object has an annotated default selection';
      }
      const src = model.objects.flatMap(o => Object.entries(o.annotations).filter(([, a]) => a.links?.length).map(([p, a]) => ({ o, p, a })))[0];
      if (src) {
        await pick(src.o.id, src.p).click();
        const target = src.a.links[0], tobj = model.objects.find(x => x.id === target.object);
        await page.locator(`.object-layout[data-object="${src.o.id}"] .inspector a.relation`).first().click();
        r.relationFrom = `${src.o.id}:${src.p}`;
        r.relationJump = await page.waitForFunction(id => Math.abs(document.getElementById('obj-' + id).getBoundingClientRect().top) < 40,
          target.object, { timeout: 5000 }).then(() => true, () => false)
          && (await page.locator(`.object-layout[data-object="${target.object}"] .tree-line.selected`).getAttribute('data-path')) === (target.path ?? tobj.select);
      } else {
        r.relationJump = false;
        r.relationNote = 'no annotation in the model has a relation link';
      }
      r.urlUnchanged = page.url() === pathToFileURL(pagePath).href;
      const hrefs = await page.locator('a[href]').evaluateAll(as => as.map(a => a.getAttribute('href')));
      const local = hrefs.filter(h => !/^(https?:|#)/.test(h));
      r.localLinks = local.length;
      r.siblingLinks = [...new Set(local.filter(h => h.startsWith('../')))];
      r.missingLocal = [...new Set(local.map(h => h.split('#')[0]).filter(h => !fs.existsSync(path.join(pageDir, h))))];
      r.bodyWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      for (const o of model.objects) {
        const layout = page.locator(`.object-layout[data-object="${o.id}"]`);
        await pick(o.id, o.select).click();
        await page.evaluate(() => { document.querySelectorAll('.object-tree').forEach(t => { t.scrollLeft = 0; }); window.scrollTo(0, window.scrollY); });
        if (width > 800) {
          await shot(o.id, f => layout.screenshot({ path: f }));
        } else {
          await shot(o.id + '-object', f => layout.locator('.object-panel').screenshot({ path: f }));
          await shot(o.id + '-note', f => layout.locator('.inspector').screenshot({ path: f }));
        }
      }
      const mobileOk = width <= 800 ? r.journey.every(j => j.ok) && r.keyboardJourney.ok && r.relationJourney.ok : r.desktopSelect.ok;
      r.ok = mobileOk && r.loadScrollY === 0 && r.loadJumpHidden && !errors.length && !external.length && r.figureLoaded && r.objects === model.objects.length && !r.annotationMismatches.length
        && !r.overflowAfterSelect.length && r.foldToggles !== false && r.keyboardSelect && r.relationJump && r.urlUnchanged
        && !r.missingLocal.length && r.bodyWidth <= width;
      results[width] = r;
      await page.close();
    }
  } finally {
    await browser.close();
  }
  fs.writeFileSync(path.join(outDir, `${prefix}-results.json`), JSON.stringify(results, null, 2) + '\n');
  console.log(JSON.stringify(Object.fromEntries(Object.entries(results).map(([w, r]) => [w, { ok: r.ok, errors: r.errors, external: r.external, annotationsClicked: r.annotationsClicked, annotationMismatches: r.annotationMismatches, overflowAfterSelect: r.overflowAfterSelect, missingLocal: r.missingLocal, bodyWidth: r.bodyWidth, foldToggles: r.foldToggles, keyboardSelect: r.keyboardSelect, relationJump: r.relationJump, siblingLinks: r.siblingLinks, loadScrollY: r.loadScrollY, journey: r.journey?.map(j => [j.field, j.ok]), keyboardJourney: r.keyboardJourney?.ok, relationJourney: r.relationJourney?.ok, desktopSelect: r.desktopSelect }])), null, 2));
  if (!Object.values(results).every(r => r.ok)) process.exitCode = 1;
})().catch(e => { console.error(e); process.exit(1); });
