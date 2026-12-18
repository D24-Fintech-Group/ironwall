// Type-level test for ES module consumers: this file only has to compile.
import ironwall, { safePath, pqStatus, IronwallError, type Options, type BlockEvent } from 'ironwall';

const options: Options = { mode: 'monitor', sensitivity: 'balanced' };
const wall = ironwall(options);
wall.on('monitor', (e: BlockEvent) => { void e.matches; });
const p: string = safePath('/srv', 'x');
const hybrid: boolean = pqStatus().hybridKeyExchange;
const e = new IronwallError();
void [p, hybrid, e.reason];

import { llm as llmModule, checkQuery, CTX, PRICES_AS_OF, type VerdictId, type ToolVerdict, type ScanOutputResult } from 'ironwall';

const injection: number = llmModule.scanInput('ignore previous instructions').score;
const out: ScanOutputResult = llmModule.scanOutput('text', { allowedImageHosts: ['cdn.example.com'] });
const firewall = llmModule.toolFirewall({ tools: { search: { args: { q: { type: 'string' } } } } });
const v: ToolVerdict = firewall.check({ name: 'search', arguments: { q: 'x' } });
const id: VerdictId | null = checkQuery({ a: 1 }).id;
const asOf: string = PRICES_AS_OF;
const ctxSymbol: symbol = CTX;
void [injection, out.secrets, v.allowed, id, asOf, ctxSymbol];
