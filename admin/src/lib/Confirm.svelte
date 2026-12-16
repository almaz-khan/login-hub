<script lang="ts">
	// A destructive button that asks first, in place (no browser dialog).
	import { Button } from '#lib/components/ui/button/index.js';

	let { label, question, onconfirm }: { label: string; question: string; onconfirm: () => unknown } = $props();
	let asking = $state(false);
</script>

{#if asking}
	<span class="flex flex-wrap items-center gap-2 text-[13px]" role="group" aria-label={question}>
		<span>{question}</span>
		<Button
			variant="destructive"
			onclick={async () => {
				await onconfirm();
				asking = false;
			}}>Yes, go ahead</Button
		>
		<Button variant="outline" onclick={() => (asking = false)}>No</Button>
	</span>
{:else}
	<Button variant="destructive" onclick={() => (asking = true)}>{label}</Button>
{/if}
