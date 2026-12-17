// Shared by the Zecnero Node and Zecnero Datum dashboards.
const $ = (id) => document.getElementById(id);
const set = (id, text) => { if ($(id).textContent !== String(text)) $(id).textContent = text; };

function si(value, unit) {
	if (value === null || value === undefined) return ['–', unit];
	const prefixes = ['', 'K', 'M', 'G', 'T'];
	let i = 0;
	while (value >= 1000 && i < prefixes.length - 1) { value /= 1000; i++; }
	return [i === 0 || value >= 100 ? Math.round(value) : value.toFixed(value >= 10 ? 1 : 2), prefixes[i] + unit];
}

function duration(seconds) {
	for (const [size, name] of [[31536000, 'year'], [86400, 'day'], [3600, 'hour'], [60, 'minute']]) {
		if (seconds >= size) {
			const n = seconds / size;
			const text = n >= 10 ? Math.round(n) : Number(n.toFixed(1));
			return `${text} ${name}${text === 1 ? '' : 's'}`;
		}
	}
	return `${Math.max(0, Math.round(seconds))} seconds`;
}

const ago = (time) => (time ? `${duration(Date.now() / 1000 - time)} ago` : '–');
const number = (n) => (n === null || n === undefined ? '–' : Number(n).toLocaleString('en-US'));

// rows: arrays of cells; a cell is text or [text, class]. Text only, so nothing is read as HTML.
function fillTable(id, rows, empty) {
	const body = $(id);
	const columns = body.closest('table').querySelectorAll('th').length;
	body.replaceChildren(...(rows.length ? rows : [{ cells: [[empty, 'empty']], span: columns }]).map((row) => {
		const tr = document.createElement('tr');
		if (row.off) tr.className = 'off';
		for (const cell of row.cells) {
			const td = document.createElement('td');
			[td.textContent, td.className] = Array.isArray(cell) ? cell : [cell, ''];
			if (row.span) td.colSpan = row.span;
			tr.append(td);
		}
		return tr;
	}));
}

// The page is served over plain HTTP, where browsers have no navigator.clipboard.
async function copy(text) {
	if (navigator.clipboard) return navigator.clipboard.writeText(text);
	const area = document.createElement('textarea');
	area.value = text;
	area.className = 'copying';
	document.body.append(area);
	area.select();
	document.execCommand('copy');
	area.remove();
}

document.addEventListener('click', async (event) => {
	const button = event.target.closest('[data-copy]');
	if (!button) return;
	const source = $(button.dataset.copy);
	await copy(source.dataset.value || source.textContent);
	const label = button.textContent;
	button.textContent = 'Copied';
	setTimeout(() => { button.textContent = label; }, 1200);
});

async function getJson(path) {
	const response = await fetch(path, { cache: 'no-store' });
	if (!response.ok) throw new Error(`HTTP ${response.status}`);
	return response.json();
}

function every(seconds, task) {
	const run = async () => {
		if (!document.hidden) await task();
		setTimeout(run, seconds * 1000);
	};
	run();
}

// The log is only loaded while it is open.
function followLog() {
	every(3, async () => {
		if (!$('log-details').open) return;
		try {
			const { lines } = await getJson('api/log');
			const log = $('log');
			const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 30;
			log.textContent = lines.join('\n') || 'Nothing yet.';
			if (atEnd) log.scrollTop = log.scrollHeight;
		} catch { /* the status above says when the app can't be reached */ }
	});
}
