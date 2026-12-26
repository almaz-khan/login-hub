<script lang="ts">
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import * as NativeSelect from '#lib/components/ui/native-select/index.js';
	import { api, enc } from '#lib/api.js';
	import { change, hub } from '#lib/hub.svelte.js';
	import { date } from '#lib/format.js';
	import type { Person } from '#lib/types.js';
	import Confirm from '#lib/Confirm.svelte';
	import Copy from '#lib/Copy.svelte';
	import Invites from '#lib/Invites.svelte';

	const s = $derived(hub.state!);

	let adding = $state({ key: '', name: '', telegram_id: '' });
	let editing = $state<string | null>(null);
	let draft = $state({ name: '', telegram_id: '' });
	let links = $state<Record<string, { link: string; expires: number }>>({});

	function appName(id: string) {
		return s.apps.find((a) => a.id === id)?.name ?? id;
	}

	async function add(event: SubmitEvent) {
		event.preventDefault();
		const ok = await change(() => api('POST', '/people', { ...adding, key: adding.key.trim(), telegram_id: adding.telegram_id.trim() }));
		if (ok) adding = { key: '', name: '', telegram_id: '' };
	}

	function edit(p: Person) {
		editing = p.key;
		draft = { name: p.name, telegram_id: p.telegram_id };
	}

	async function save(event: SubmitEvent, key: string) {
		event.preventDefault();
		if (await change(() => api('PUT', `/people/${enc(key)}`, { name: draft.name, telegram_id: draft.telegram_id.trim() }))) {
			editing = null;
		}
	}

	async function makeLink(key: string) {
		await change(async () => {
			links[key] = await api<{ link: string; expires: number }>('POST', `/people/${enc(key)}/enroll`);
		});
	}
</script>

<Card.Root>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h1 class="text-[26px] leading-[1.15] font-extrabold">People</h1>
		<label class="flex flex-wrap items-center gap-2 text-[13px] text-secondary-foreground">
			The bot reports refusals to
			<NativeSelect.Root
				value={s.notify}
				onchange={(e) => change(() => api('PUT', '/settings', { notify: e.currentTarget.value }))}
			>
				<NativeSelect.Option value="">nobody</NativeSelect.Option>
				{#each s.people.filter((p) => p.telegram_id) as p (p.key)}
					<NativeSelect.Option value={p.key}>{p.name}</NativeSelect.Option>
				{/each}
			</NativeSelect.Root>
		</label>
	</div>

	<div class="grid divide-y *:py-2.5">
		{#each s.people as p (p.key)}
			<article class="grid gap-3" aria-label={p.name}>
				{#if editing === p.key}
					<form class="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-3" onsubmit={(e) => save(e, p.key)}>
						<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">Name<Input bind:value={draft.name} required /></label>
						<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">Telegram id<Input bind:value={draft.telegram_id} inputmode="numeric" placeholder="none" /></label>
						<div class="flex flex-wrap items-center gap-2">
							<Button type="submit" disabled={hub.busy}>Save</Button>
							<Button variant="outline" onclick={() => ((editing = null), (hub.error = ''))}>Cancel</Button>
						</div>
					</form>
				{:else}
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<h2 class="text-lg leading-[1.15] font-bold">{p.name}</h2>
							<p class="text-[13px] text-muted-foreground">
								<span class="mono">{p.key}</span> · Telegram {p.telegram_id || '—'} · last seen {date(p.last_seen)}
							</p>
						</div>
						<div class="flex flex-wrap items-center gap-2">
							<Button variant="outline" onclick={() => edit(p)}>Edit</Button>
							{#if p.key !== s.me}
								<Confirm label="Delete" question={`Delete ${p.name}? Their access and passkeys go too.`} onconfirm={() => change(() => api('DELETE', `/people/${enc(p.key)}`))} />
							{/if}
						</div>
					</div>
				{/if}

				<div class="flex flex-wrap items-center gap-2 text-[13px]">
					<span class="text-muted-foreground">Groups:</span>
					{#each p.groups as g (g)}<Badge variant="secondary">{g}</Badge>{:else}<span class="text-muted-foreground">—</span>{/each}
					<span class="text-muted-foreground">Apps:</span>
					{#each p.apps as a (a)}<Badge>{appName(a)}</Badge>{:else}<span class="text-muted-foreground">—</span>{/each}
				</div>

				<div class="grid gap-3 text-[13px]">
					{#each p.passkeys as k (k.id)}
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span>🔑 {k.label} <span class="text-muted-foreground">· since {date(k.created)} · last used {date(k.last_used)}</span></span>
							<Confirm label="Delete passkey" question={`Delete the passkey “${k.label}”?`} onconfirm={() => change(() => api('DELETE', `/passkeys/${enc(k.id)}`))} />
						</div>
					{/each}
					{#if links[p.key]}
						<div class="success grid gap-2 rounded-lg bg-success px-3.5 py-2.5 text-success-foreground">
							<span>Link for {p.name}: works once, for 24 hours.</span>
							<span class="mono">{links[p.key].link}</span>
							<Copy text={links[p.key].link} />
						</div>
					{:else}
						<div><Button variant="link" onclick={() => makeLink(p.key)} disabled={hub.busy}>Passkey link</Button></div>
					{/if}
				</div>
			</article>
		{/each}
	</div>
</Card.Root>

<Invites />

<Card.Root>
	<h2 class="text-lg leading-[1.15] font-bold">New person</h2>
	<form class="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-3" onsubmit={add}>
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">
			Key
			<Input bind:value={adding.key} required pattern="[A-Za-z0-9][A-Za-z0-9_\-]{'{0,63}'}" placeholder="For example, Anna" />
			<span class="text-muted-foreground">Apps see it as sub. It can't change later.</span>
		</label>
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">Name<Input bind:value={adding.name} required /></label>
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">
			Telegram id
			<Input bind:value={adding.telegram_id} inputmode="numeric" placeholder="optional" />
			<span class="text-muted-foreground">The number in the bot's “No access” message.</span>
		</label>
		<div class="flex flex-wrap items-center gap-2"><Button type="submit" disabled={hub.busy}>Add</Button></div>
	</form>
</Card.Root>
