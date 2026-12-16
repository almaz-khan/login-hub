<script lang="ts">
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
	import { onMount } from 'svelte';
	import { api } from '#lib/api.js';
	import { hub } from '#lib/hub.svelte.js';
	import { when } from '#lib/format.js';
	import type { AuditEntry } from '#lib/types.js';

	let entries = $state<AuditEntry[]>([]);
	let more = $state(true);
	let loading = $state(false);

	async function load() {
		loading = true;
		try {
			const before = entries.length ? entries[entries.length - 1].id : 0;
			const page = await api<AuditEntry[]>('GET', `/audit${before ? `?before=${before}` : ''}`);
			entries = [...entries, ...page];
			more = page.length === 100;
		} catch (e) {
			hub.error = (e as Error).message;
		} finally {
			loading = false;
		}
	}

	onMount(load);
</script>

<Card.Root>
	<h1 class="text-[26px] leading-[1.15] font-extrabold">Audit log</h1>
	<p class="text-[13px] text-muted-foreground">Every change: who, when and what. Sign-ins and refusals are in the hub's log on Railway.</p>
	<Table.Root class="text-sm">
		<Table.Header>
			<Table.Row class="hover:bg-transparent">
				{#each ['When', 'Who', 'What', 'Details'] as h (h)}
					<Table.Head class="h-auto p-2 align-top font-semibold whitespace-normal text-muted-foreground">{h}</Table.Head>
				{/each}
			</Table.Row>
		</Table.Header>
		<Table.Body>
			{#each entries as a (a.id)}
				<Table.Row>
					<Table.Cell class="align-top whitespace-normal">{when(a.at)}</Table.Cell>
					<Table.Cell class="align-top whitespace-normal">{a.actor}</Table.Cell>
					<Table.Cell class="align-top whitespace-normal">{a.action}</Table.Cell>
					<Table.Cell class="mono align-top whitespace-normal">{a.detail}</Table.Cell>
				</Table.Row>
			{/each}
		</Table.Body>
	</Table.Root>
	{#if more}
		<div><Button variant="outline" onclick={load} disabled={loading}>More</Button></div>
	{/if}
</Card.Root>
