<script lang="ts" module>
	import type { VariantProps } from "tailwind-variants/lite";
	import { tv } from "#lib/utils.js";

	// The admin's chips (made from shadcn's badges): outlined, with the theme's corners. default is the theme's
	// primary colour (on, allowed), secondary a plain one.
	export const badgeVariants = tv({
		base: "group/badge inline-flex w-fit shrink-0 items-center justify-center gap-1 overflow-hidden whitespace-nowrap rounded-md bg-background px-2.5 py-0.5 text-[12px] inset-ring transition-all focus-visible:outline-3 focus-visible:outline-solid focus-visible:outline-ring [&>svg]:pointer-events-none [&>svg]:size-3!",
		variants: {
			variant: {
				default: "text-primary inset-ring-primary",
				secondary: "text-secondary-foreground inset-ring-input",
				destructive: "text-destructive inset-ring-destructive",
				outline: "text-foreground inset-ring-border",
				ghost: "bg-transparent text-foreground inset-ring-transparent",
				link: "bg-transparent text-primary underline inset-ring-transparent",
			},
		},
		defaultVariants: {
			variant: "default",
		},
	});

	export type BadgeVariant = VariantProps<typeof badgeVariants>["variant"];
</script>

<script lang="ts">
	import { cn, type WithElementRef } from "#lib/utils.js";
	import type { HTMLAnchorAttributes } from "svelte/elements";

	let {
		ref = $bindable(null),
		href,
		class: className,
		variant = "default",
		children,
		...restProps
	}: WithElementRef<HTMLAnchorAttributes> & {
		variant?: BadgeVariant;
	} = $props();
</script>

<svelte:element
	this={href ? "a" : "span"}
	bind:this={ref}
	data-slot="badge"
	{href}
	class={cn(badgeVariants({ variant }), className)}
	{...restProps}
>
	{@render children?.()}
</svelte:element>
