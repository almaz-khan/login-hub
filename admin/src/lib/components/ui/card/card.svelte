<script lang="ts">
	// The admin's panels (made from shadcn's card): the theme's card colour, no ring, a grid of
	// what's in it.
	import { cn, type WithElementRef } from "#lib/utils.js";
	import type { HTMLAttributes } from "svelte/elements";

	let {
		ref = $bindable(null),
		class: className,
		children,
		size = "default",
		...restProps
	}: WithElementRef<HTMLAttributes<HTMLDivElement>> & { size?: "default" | "sm" } = $props();
</script>

<div
	bind:this={ref}
	data-slot="card"
	data-size={size}
	class={cn("group/card grid gap-3.5 rounded-[calc(var(--radius)*1.6)] bg-card p-[18px] text-card-foreground shadow-sm", className)}
	{...restProps}
>
	{@render children?.()}
</div>
