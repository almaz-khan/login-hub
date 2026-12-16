<script lang="ts">
	import { Button } from '#lib/components/ui/button/index.js';

	let { text, label = 'Copy' }: { text: string; label?: string } = $props();
	let done = $state(false);

	async function copy() {
		try {
			await navigator.clipboard.writeText(text);
			done = true;
			setTimeout(() => (done = false), 2000);
		} catch {
			done = false;
		}
	}
</script>

<div><Button variant="outline" onclick={copy}>{done ? 'Copied' : label}</Button></div>
