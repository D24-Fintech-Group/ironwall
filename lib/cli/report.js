'use strict';

/**
 * ironwall report: the startup report of the firewall this project's options describe,
 * with the footprint measured the way it cannot be inside an application: the size of the
 * package on disk, and load time, build time and heap in a process that does nothing else.
 */

const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { openWall, flags } = require('./config-file');
const { TARGETS } = require('../core/deployment');

const PROBE = [
  'const { performance } = require("node:perf_hooks");',
  'const h0 = process.memoryUsage().heapUsed;',
  'const t0 = performance.now();',
  'const ironwall = require(process.argv[1]);',
  'const t1 = performance.now();',
  'const wall = ironwall({ log: false });',
  'const t2 = performance.now();',
  'const h1 = process.memoryUsage().heapUsed;',
  'wall.close();',
  'process.stdout.write(JSON.stringify({ loadMs: t1 - t0, constructMs: t2 - t1, heapMB: (h1 - h0) / 1048576 }));'
].join('\n');

/** Load and build the package with default options in a process of its own. null when that cannot be done. */
function isolated() {
  try {
    const out = execFileSync(process.execPath, ['-e', PROBE, path.join(__dirname, '..', '..')], { encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
    const m = JSON.parse(out);
    const r1 = (n) => Math.round(n * 10) / 10;
    return { loadMs: r1(m.loadMs), constructMs: r1(m.constructMs), startupMs: r1(m.loadMs + m.constructMs), heapMB: r1(Math.max(0, m.heapMB)) };
  } catch (_) { return null; }
}

function verdict(ok) { return ok ? 'within target' : 'OVER TARGET'; }

module.exports = {
  name: 'report',
  summary: 'startup report: states, decisions, loosened',
  usage: 'report [--json]',
  async run(args, io) {
    const f = flags(args, {});
    if (f.error !== '' || f.rest.length !== 0) { io.err('ironwall report: ' + (f.error || 'unexpected argument ' + f.rest[0])); return 2; }
    let opened = null;
    try {
      opened = await openWall(io);
      const data = opened.reporting.json();
      const size = opened.reporting.footprint({ size: true });
      const probe = isolated();
      const footprint = {
        sourceKB: size.sourceKB, files: size.files, isolated: probe,
        targets: { sourceKB: TARGETS.sourceKB, heapMB: TARGETS.heapMB, startupMs: TARGETS.startupMs },
        sourceOk: size.sourceKB <= TARGETS.sourceKB,
        heapOk: probe === null ? null : probe.heapMB <= TARGETS.heapMB,
        startupOk: probe === null ? null : probe.startupMs <= TARGETS.startupMs
      };
      if (io.json) io.out(JSON.stringify(Object.assign({ config: opened.file }, data, { measured: footprint }), null, 2));
      else {
        io.out(opened.reporting.text());
        io.out('  measured alone, default options:');
        io.out('    source   ' + size.sourceKB + ' KB in ' + size.files + ' files (target ' + TARGETS.sourceKB + ' KB): ' + verdict(footprint.sourceOk));
        if (probe === null) io.out('    startup and heap could not be measured in a process of their own');
        else {
          io.out('    startup  ' + probe.startupMs + ' ms (load ' + probe.loadMs + ', build ' + probe.constructMs + '; target ' + TARGETS.startupMs + ' ms): ' + verdict(footprint.startupOk));
          io.out('    heap     ' + probe.heapMB + ' MB (target ' + TARGETS.heapMB + ' MB): ' + verdict(footprint.heapOk));
        }
        io.out('  options: ' + (opened.file === null ? 'defaults (no ironwall.config file here)' : opened.file));
      }
      return data.level === 'fail' ? 1 : 0;
    } catch (e) {
      io.err('ironwall report: ' + (e && e.message ? e.message : String(e)));
      return 2;
    } finally {
      if (opened !== null) opened.wall.close();
    }
  }
};
