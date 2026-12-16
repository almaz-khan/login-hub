<script lang="ts">
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { api, enc } from '#lib/api.js';
	import { change, hub } from '#lib/hub.svelte.js';
	import { date, methodName } from '#lib/format.js';
	import type { App, AppDraft } from '#lib/types.js';
	import AppForm from '#lib/AppForm.svelte';
	import Confirm from '#lib/Confirm.svelte';
	import Copy from '#lib/Copy.svelte';

	const s = $derived(hub.state!);
	const issuer = location.origin;

	const blank = (): AppDraft => ({ name: '', redirects: '', logouts: '', login: ['telegram'], allow: [] });
	let newID = $state('');
	let newDraft = $state<AppDraft>(blank());
	let editing = $state<string | null>(null);
	let draft = $state<AppDraft>(blank());
	// a client secret, shown once: right after it was made
	let secret = $state<{ app: string; value: string } | null>(null);

	const lines = (s: string) =>
		s
			.split('\n')
			.map((l) => l.trim())
			.filter(Boolean);

	const body = (d: AppDraft) => ({
		name: d.name,
		redirect_uris: lines(d.redirects),
		post_logout_redirect_uris: lines(d.logouts),
		login: d.login,
		allow: d.allow
	});

	function who(a: App) {
		return a.allow
			.map((x) => (x.startsWith('group:') ? `group ${x.slice(6)}` : (s.people.find((p) => p.key === x)?.name ?? x)))
			.join(', ');
	}

	function edit(a: App) {
		editing = a.id;
		draft = {
			name: a.name,
			redirects: a.redirect_uris.join('\n'),
			logouts: a.post_logout_redirect_uris.join('\n'),
			login: [...a.login],
			allow: [...a.allow]
		};
	}

	async function save(id: string) {
		if (await change(() => api('PUT', `/apps/${enc(id)}`, body(draft)))) editing = null;
	}

	async function create() {
		const id = newID.trim();
		await change(async () => {
			const out = await api<{ secret: string }>('POST', '/apps', { id, ...body(newDraft) });
			secret = { app: id, value: out.secret };
			newID = '';
			newDraft = blank();
		});
	}

	async function rotate(id: string) {
		await change(async () => {
			const out = await api<{ secret: string }>('POST', `/apps/${enc(id)}/secret`);
			secret = { app: id, value: out.secret };
		});
	}
</script>

{#if secret}
	<section class="success grid gap-2 rounded-[calc(var(--radius)*1.2)] bg-success px-3.5 py-2.5 text-success-foreground" aria-live="polite">
		<strong>Secret for {secret.app}: shown only now</strong>
		<span>Put it in the app's variables, next to the others:</span>
		<span class="mono">OIDC_ISSUER={issuer}<br />OIDC_CLIENT_ID={secret.app}<br />OIDC_CLIENT_SECRET={secret.value}</span>
		<div class="flex flex-wrap items-center gap-2">
			<Copy text={secret.value} label="Copy the secret" />
			<Button variant="outline" onclick={() => (secret = null)}>Saved it, hide</Button>
		</div>
	</section>
{/if}

<Card.Root>
	<h1 class="text-[26px] leading-[1.15] font-extrabold">Apps</h1>
	<div class="grid divide-y *:py-2.5">
		{#each s.apps as a (a.id)}
			<article class="grid gap-3" aria-label={a.name}>
				{#if editing === a.id}
					<AppForm bind:draft people={s.people} groups={s.groups} busy={hub.busy} submit="Save" onsubmit={() => save(a.id)}>
						<div class="flex flex-wrap items-center justify-between gap-2">
							<h2 class="text-lg leading-[1.15] font-bold">{a.name} <span class="mono text-muted-foreground">{a.id}</span></h2>
							<Button variant="outline" onclick={() => (editing = null)}>Cancel</Button>
						</div>
					</AppForm>
				{:else}
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<h2 class="text-lg leading-[1.15] font-bold">{a.name}</h2>
							<p class="text-[13px] text-muted-foreground"><span class="mono">{a.id}</span> · since {date(a.created)}</p>
						</div>
						<div class="flex flex-wrap items-center gap-2">
							<Button variant="outline" onclick={() => edit(a)}>Edit</Button>
							<Confirm label="New secret" question="The old secret stops working at once. Make a new one?" onconfirm={() => rotate(a.id)} />
							<Confirm label="Delete" question={`Delete ${a.name}? Signing in to it stops working.`} onconfirm={() => change(() => api('DELETE', `/apps/${enc(a.id)}`))} />
						</div>
					</div>
					<div class="flex flex-wrap items-center gap-2 text-[13px]">
						<span class="text-muted-foreground">Sign-in:</span>
						{#each a.login as m (m)}<Badge>{methodName[m]}</Badge>{/each}
						<span class="text-muted-foreground">Who:</span>
						<span>{who(a) || 'nobody'}</span>
					</div>
					<div class="mono text-muted-foreground">
						{#each a.redirect_uris as u (u)}<div>↩ {u}</div>{/each}
						{#each a.post_logout_redirect_uris as u (u)}<div>⇥ {u}</div>{/each}
					</div>
				{/if}
			</article>
		{/each}
	</div>
</Card.Root>

<Card.Root>
	<h2 class="text-lg leading-[1.15] font-bold">New app</h2>
	<AppForm bind:draft={newDraft} people={s.people} groups={s.groups} busy={hub.busy} submit="Add and make a secret" onsubmit={create}>
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">
			Client id
			<Input bind:value={newID} required pattern="[a-z0-9][a-z0-9\-]{'{0,62}'}" placeholder="for example, running-club" />
			<span class="text-muted-foreground">Lowercase Latin letters, digits and -. It can't change later.</span>
		</label>
	</AppForm>
</Card.Root>
