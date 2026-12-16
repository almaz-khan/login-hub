<script lang="ts">
	// An app's settings: name, exact URLs, login methods, who may open it.
	import { Button } from '#lib/components/ui/button/index.js';
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Textarea } from '#lib/components/ui/textarea/index.js';
	import type { AppDraft, Group, Method, Person } from './types.js';
	import { methodName } from './format.js';

	let {
		draft = $bindable(),
		people,
		groups,
		busy,
		submit,
		onsubmit,
		children
	}: {
		draft: AppDraft;
		people: Person[];
		groups: Group[];
		busy: boolean;
		submit: string;
		onsubmit: () => void;
		children?: import('svelte').Snippet;
	} = $props();

	const methods: Method[] = ['telegram', 'passkey'];

	function toggle<T>(list: T[], v: T, on: boolean): T[] {
		return on ? [...list, v] : list.filter((x) => x !== v);
	}
</script>

<form
	class="grid gap-3"
	onsubmit={(e) => {
		e.preventDefault();
		onsubmit();
	}}
>
	{@render children?.()}
	<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">Name<Input bind:value={draft.name} required /></label>
	<div class="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-3">
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">
			Redirect URLs after sign-in
			<Textarea bind:value={draft.redirects} required placeholder="https://app.almaz.dev/auth/callback" />
			<span class="text-muted-foreground">One per line, exactly as the app sends them. https only.</span>
		</label>
		<label class="grid content-start gap-1 text-[13px] text-secondary-foreground">
			Return URLs after sign-out
			<Textarea bind:value={draft.logouts} placeholder="https://app.almaz.dev/" />
			<span class="text-muted-foreground">Optional.</span>
		</label>
	</div>
	<fieldset class="grid gap-3 rounded-[calc(var(--radius)*1.2)] border px-3 pt-2.5 pb-3">
		<legend class="px-1 text-[13px] text-secondary-foreground">Sign-in methods</legend>
		<div class="flex flex-wrap items-center gap-2">
			{#each methods as m (m)}
				<label class="flex items-center gap-2 text-sm leading-normal text-foreground">
					<Checkbox bind:checked={() => draft.login.includes(m), (on) => (draft.login = toggle(draft.login, m, on))} />
					{methodName[m]}
				</label>
			{/each}
		</div>
	</fieldset>
	<fieldset class="grid gap-3 rounded-[calc(var(--radius)*1.2)] border px-3 pt-2.5 pb-3">
		<legend class="px-1 text-[13px] text-secondary-foreground">Who may open it</legend>
		<div class="flex flex-wrap items-center gap-2">
			{#each groups as g (g.name)}
				<label class="flex items-center gap-2 text-sm leading-normal text-foreground">
					<Checkbox bind:checked={() => draft.allow.includes(`group:${g.name}`), (on) => (draft.allow = toggle(draft.allow, `group:${g.name}`, on))} />
					group <span class="mono">{g.name}</span>
				</label>
			{/each}
		</div>
		<div class="flex flex-wrap items-center gap-2">
			{#each people as p (p.key)}
				<label class="flex items-center gap-2 text-sm leading-normal text-foreground">
					<Checkbox bind:checked={() => draft.allow.includes(p.key), (on) => (draft.allow = toggle(draft.allow, p.key, on))} />
					{p.name}
				</label>
			{/each}
		</div>
	</fieldset>
	<div class="flex flex-wrap items-center gap-2"><Button type="submit" disabled={busy}>{submit}</Button></div>
</form>
