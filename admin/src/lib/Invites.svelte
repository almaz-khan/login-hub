<script lang="ts">
	// Registration links: each lets one new person add themselves to the hub, into the picked groups.
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import * as NativeSelect from '#lib/components/ui/native-select/index.js';
	import { api, enc } from '#lib/api.js';
	import { change, hub } from '#lib/hub.svelte.js';
	import { when } from '#lib/format.js';
	import Confirm from '#lib/Confirm.svelte';
	import Copy from '#lib/Copy.svelte';

	const s = $derived(hub.state!);

	let picked = $state<Record<string, boolean>>({});
	let days = $state('7');
	let made = $state<{ link: string; expires: number } | null>(null);

	// what the picked groups open, so it's clear what the link gives
	const groups = $derived(s.groups.map((g) => g.name).filter((g) => picked[g]));
	const opens = $derived(s.apps.filter((a) => groups.some((g) => a.allow.includes(`group:${g}`))).map((a) => a.name));

	async function make(event: SubmitEvent) {
		event.preventDefault();
		made = null;
		await change(async () => {
			made = await api<{ link: string; expires: number }>('POST', '/invites', { groups, days: Number(days) });
		});
	}
</script>

<Card.Root role="region" aria-labelledby="invites">
	<div class="grid gap-1">
		<h2 id="invites" class="text-lg leading-[1.15] font-bold">Registration link</h2>
		<p class="text-[13px] text-muted-foreground">One new person opens it and adds themselves, with Telegram or a passkey. It works once.</p>
	</div>
	<form class="grid gap-3" onsubmit={make}>
		<div class="flex flex-wrap items-center gap-3 text-[13px]" role="group" aria-label="Groups they join">
			<span class="text-muted-foreground">Groups they join:</span>
			{#each s.groups as g (g.name)}
				<label class="flex items-center gap-2 text-sm leading-normal text-foreground">
					<Checkbox bind:checked={() => picked[g.name] ?? false, (on) => (picked[g.name] = on)} />
					{g.name}
				</label>
			{:else}
				<span class="text-muted-foreground">no groups yet</span>
			{/each}
		</div>
		<p class="text-[13px] text-muted-foreground">
			{opens.length ? `They can open: ${opens.join(', ')}` : "They can't open any app until you give them access."}
		</p>
		<div class="flex flex-wrap items-center gap-2">
			<label class="flex flex-wrap items-center gap-2 text-[13px] text-secondary-foreground">
				Works for
				<NativeSelect.Root bind:value={days}>
					<NativeSelect.Option value="1">1 day</NativeSelect.Option>
					<NativeSelect.Option value="7">7 days</NativeSelect.Option>
					<NativeSelect.Option value="30">30 days</NativeSelect.Option>
				</NativeSelect.Root>
			</label>
			<Button type="submit" disabled={hub.busy}>Make link</Button>
		</div>
	</form>

	{#if made}
		<div class="success grid gap-2 rounded-lg bg-success px-3.5 py-2.5 text-[13px] text-success-foreground">
			<span>Works once, until {when(made.expires)}. Copy it now: it isn't shown again.</span>
			<span class="mono">{made.link}</span>
			<Copy text={made.link} />
		</div>
	{/if}

	{#if s.invites.length}
		<div class="grid gap-2 text-[13px]">
			<h3 class="text-muted-foreground">Not used yet</h3>
			{#each s.invites as i (i.id)}
				<div class="flex flex-wrap items-center justify-between gap-2">
					<span>
						{i.groups.join(', ') || 'no groups'}
						<span class="text-muted-foreground">· made {when(i.created)} · works until {when(i.expires)}</span>
					</span>
					<Confirm
						label="Delete link"
						question="Delete this link? It stops working."
						onconfirm={async () => {
							if (await change(() => api('DELETE', `/invites/${enc(i.id)}`))) made = null;
						}}
					/>
				</div>
			{/each}
		</div>
	{/if}
</Card.Root>
