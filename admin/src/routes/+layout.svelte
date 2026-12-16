<script lang="ts">
	import { Button } from '#lib/components/ui/button/index.js';
	import '../app.css';
	import { onMount } from 'svelte';
	import { afterNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { resolve } from '$app/paths';
	import { hub, reload } from '#lib/hub.svelte.js';

	let { children } = $props();

	const tabs = [
		{ href: resolve('/'), label: 'People' },
		{ href: resolve('/groups'), label: 'Groups' },
		{ href: resolve('/apps'), label: 'Apps' },
		{ href: resolve('/audit'), label: 'Audit log' }
	];

	onMount(reload);
	// an error belongs to the page it happened on
	afterNavigate(() => (hub.error = ''));
</script>

<header class="sticky top-0 z-[1] grid gap-2.5 border-b bg-background px-4 pt-3.5">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex flex-wrap items-center gap-2">
			<strong>Admin</strong>
			{#if hub.state}<span class="text-[13px] text-muted-foreground">signed in as {hub.state.me}</span>{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2 text-[13px]">
			<a class="text-primary underline" href="/admin/backup" download>Download a database backup</a>
			<a class="text-primary underline" href="/">Hub</a>
		</div>
	</div>
	<nav class="flex flex-wrap items-center gap-2" aria-label="Sections">
		{#each tabs as tab (tab.href)}
			<a
				class="mr-3 border-b-2 border-transparent px-1 pt-2 pb-2.5 text-muted-foreground aria-[current=page]:border-primary aria-[current=page]:text-foreground"
				href={tab.href}
				aria-current={page.url.pathname === tab.href ? 'page' : undefined}>{tab.label}</a
			>
		{/each}
	</nav>
</header>

<main class="mx-auto grid max-w-[980px] gap-4 px-4 pt-[18px] pb-12">
	{#if hub.error}
		<div class="flex flex-wrap items-center justify-between gap-2 rounded-[calc(var(--radius)*1.2)] bg-destructive/15 px-3.5 py-2.5 text-destructive" role="alert">
			<span>{hub.error}</span>
			<Button variant="link" onclick={() => (hub.error = '')}>Close</Button>
		</div>
	{/if}
	{#if hub.state}
		{@render children()}
	{:else if !hub.error}
		<p class="text-muted-foreground">Loading…</p>
	{/if}
</main>
