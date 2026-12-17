const LABELS = { ready: ['Mining ready', 'good'], setup: ['Needs an address', 'busy'], syncing: ['Node is syncing', 'busy'], waiting: ['Waiting', 'busy'] };

function rate(id, value) {
	const [text, unit] = si(value, 'H/s');
	set(id, text);
	set(`${id}-unit`, unit);
}

function blockStatus(b) {
	if (b.result !== 'accepted') return [`Not accepted: ${b.result}`, 'error'];
	if (b.confirmations === -1) return ['Orphaned', 'error'];
	return b.confirmations ? `${number(b.confirmations)} confirmation${b.confirmations === 1 ? '' : 's'}` : 'Accepted';
}

function show(s) {
	const [label, tone] = LABELS[s.state];
	set('pill', label);
	$('pill').dataset.tone = s.payout.error ? 'bad' : tone;
	const sync = s.state === 'syncing' ? ` Block ${number(s.sync.blocks)} of about ${number(s.sync.estimated_height)}.` : '';
	set('message', s.message + sync);

	rate('rate', s.hashrate['10m']);
	rate('hour', s.hashrate['1h']);
	rate('net', s.networkHashrate);
	set('miners', s.miners);
	set('height', number(s.height));
	set('algo', s.algo || '\u00a0');
	set('time', s.secondsPerBlock ? duration(s.secondsPerBlock) : '–');
	set('found', number(s.blocksFound));

	const p = s.payout;
	set('payout', p.address || 'not set');
	set('reward', p.reward ? `${p.reward / 1e8} ZMR` : p.address && !p.transparent ? 'shielded' : '–');
	$('check').className = p.error ? 'error' : '';
	set('check', p.error || (!p.checked ? '–' : p.transparent
		? 'Every block template pays this address'
		: 'Zecnero Node is set to this address. Shielded payouts can\'t be read from the template.'));

	const url = `${s.stratum.host}:${s.stratum.port}`;
	set('stratum', url);
	set('example', `./xmrig -a rx/zecnero2 -o ${url} -u rig1 -p x`);

	set('miner-count', s.miners || '');
	fillTable('miner-rows', s.workers.map((w) => ({ off: !w.connections, cells: [
		w.name, w.address || 'Offline', [si(w.hashrate_10m, 'H/s').join(' '), 'num'], [si(w.hashrate_1h, 'H/s').join(' '), 'num'],
		[number(w.difficulty), 'num'], [number(w.accepted), 'num'], [number(w.rejected), 'num'], [number(w.invalid), 'num'],
		[ago(w.last_share), 'num']] })), 'No miners have connected yet');
	fillTable('block-rows', s.blocks.map((b) => ({ cells: [
		new Date(b.time * 1000).toLocaleString(), [number(b.height), 'num'], b.worker, blockStatus(b), b.hash] })), 'No blocks found yet');
}

async function refresh() {
	try {
		show(await getJson('api/status'));
		$('offline').hidden = true;
	} catch {
		$('offline').hidden = false;
	}
}

$('payout-form').addEventListener('submit', async (event) => {
	event.preventDefault();
	const result = $('payout-result');
	$('payout-save').disabled = true;
	result.className = 'hint';
	result.textContent = 'Saving. This waits for a moment if a block was just found.';
	try {
		const response = await fetch('api/payout', { method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ address: $('payout-input').value.trim() }) });
		const reply = await response.json();
		if (!response.ok) throw new Error(reply.error);
		result.textContent = 'Saved. Miners reconnect by themselves once zecnerod is back.';
		$('payout-input').value = '';
	} catch (error) {
		result.className = 'hint error';
		result.textContent = error.message;
	}
	$('payout-save').disabled = false;
	refresh();
});

every(3, refresh);
followLog();
