<script lang="ts">
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { api, enc } from '#lib/api.js';
	import { change, hub } from '#lib/hub.svelte.js';
	import Confirm from '#lib/Confirm.svelte';

	const s = $derived(hub.state!);
	let name = $state('');

	function usedBy(group: string) {
		return s.apps.filter((a) => a.allow.includes(`group:${group}`)).map((a) => a.name);
	}

	// A box shows its new state while the save is in flight (as the native checkbox did);
	// once change() has reloaded, the server's membership shows again, so a failed save
	// puts the box back. Only that group's boxes wait for the save (a save sends the whole
	// member list), and they don't fade: fading every box on the page made it blink.
	let pending = $state<Record<string, boolean>>({});
	let saving = $state<Record<string, boolean>>({});

	async function toggle(group: string, members: string[], key: string, on: boolean) {
		const id = `${group}\u0000${key}`;
		pending[id] = on;
		saving[group] = true;
		const next = on ? [...members, key] : members.filter((m) => m !== key);
		await change(() => api('PUT', `/groups/${enc(group)}/members`, { members: next }));
		delete pending[id];
		delete saving[group];
	}

	async function add(event: SubmitEvent) {
		event.preventDefault();
		if (await change(() => api('POST', '/groups', { name: name.trim() }))) name = '';
	}
</script>

<Card.Root>
	<h1 class="text-[26px] leading-[1.15] font-extrabold">Groups</h1>
	<p class="text-[13px] text-muted-foreground">An app can be opened to a whole group: whoever is in it gets in.</p>
	<div class="grid divide-y *:py-2.5">
		{#each s.groups as g (g.name)}
			<article class="grid gap-3" aria-label={g.name}>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h2 class="mono font-bold">{g.name}</h2>
						<p class="text-[13px] text-muted-foreground">
							{g.members.length} {g.members.length === 1 ? 'person' : 'people'} · apps: {usedBy(g.name).join(', ') || '—'}
						</p>
					</div>
					<Confirm label="Delete" question={`Delete the group ${g.name}? Its access to apps goes with it.`} onconfirm={() => change(() => api('DELETE', `/groups/${enc(g.name)}`))} />
				</div>
				<div class="flex flex-wrap items-center gap-2">
					{#each s.people as p (p.key)}
						<label class="flex items-center gap-2 text-sm leading-normal text-foreground">
							<Checkbox
								bind:checked={
									() => pending[`${g.name}\u0000${p.key}`] ?? g.members.includes(p.key),
									(on) => toggle(g.name, g.members, p.key, on)
								}
								disabled={saving[g.name]}
								class="disabled:cursor-progress disabled:opacity-100"
							/>
							{p.name}
						</label>
					{/each}
				</div>
			</article>
		{:else}
			<p class="text-muted-foreground">No groups yet.</p>
		{/each}
	</div>
</Card.Root>

<Card.Root>
	<h2 class="text-lg leading-[1.15] font-bold">New group</h2>
	<form class="flex flex-wrap items-center gap-2" onsubmit={add}>
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">
			Name
			<Input bind:value={name} required pattern="[a-z0-9][a-z0-9\-]{'{0,62}'}" placeholder="for example, club" />
		</label>
		<Button type="submit" disabled={hub.busy}>Add</Button>
	</form>
</Card.Root>
