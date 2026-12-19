<script lang="ts" module>
	import type { VariantProps } from "tailwind-variants/lite";
	import { cn, tv, type WithElementRef } from "#lib/utils.js";
	import type { HTMLAnchorAttributes, HTMLButtonAttributes } from "svelte/elements";

	// The admin's buttons (made from shadcn's): the theme's corners and colours. default is the main
	// action, outline the quiet one, destructive the one that removes, link a link.
	export const buttonVariants = tv({
		base: "group/button inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-md px-4 py-2 font-semibold transition-all outline-none select-none focus-visible:outline-3 focus-visible:outline-solid focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-progress disabled:opacity-55 aria-invalid:inset-ring aria-invalid:inset-ring-destructive [&_svg:not([class*='size-'])]:size-4 [&_svg]:pointer-events-none [&_svg]:shrink-0",
		variants: {
			variant: {
				default: "bg-primary text-primary-foreground",
				outline: "bg-transparent text-foreground inset-ring inset-ring-input",
				secondary: "bg-secondary text-secondary-foreground",
				ghost: "bg-transparent text-foreground hover:bg-muted",
				destructive: "bg-transparent text-destructive inset-ring inset-ring-destructive",
				link: "bg-transparent p-0 font-medium text-primary underline",
			},
			size: {
				default: "",
				sm: "px-3 py-1 text-[13px]",
				lg: "px-5 py-2.5",
				xs: "px-2 py-0.5 text-[12px]",
				icon: "size-9 p-0",
				"icon-xs": "size-6 p-0 [&_svg:not([class*='size-'])]:size-3",
				"icon-sm": "size-8 p-0",
				"icon-lg": "size-10 p-0",
			},
		},
		compoundVariants: [{ variant: "link", class: "p-0" }],
		defaultVariants: {
			variant: "default",
			size: "default",
		},
	});

	export type ButtonVariant = VariantProps<typeof buttonVariants>["variant"];
	export type ButtonSize = VariantProps<typeof buttonVariants>["size"];

	export type ButtonProps = WithElementRef<HTMLButtonAttributes> &
		WithElementRef<HTMLAnchorAttributes> & {
			variant?: ButtonVariant;
			size?: ButtonSize;
		};
</script>

<script lang="ts">
	let {
		class: className,
		variant = "default",
		size = "default",
		ref = $bindable(null),
		href = undefined,
		type = "button",
		disabled,
		children,
		...restProps
	}: ButtonProps = $props();
</script>

{#if href}
	<a
		bind:this={ref}
		data-slot="button"
		class={cn(buttonVariants({ variant, size }), className)}
		href={disabled ? undefined : href}
		aria-disabled={disabled}
		role={disabled ? "link" : undefined}
		tabindex={disabled ? -1 : undefined}
		{...restProps}
	>
		{@render children?.()}
	</a>
{:else}
	<button
		bind:this={ref}
		data-slot="button"
		class={cn(buttonVariants({ variant, size }), className)}
		{type}
		{disabled}
		{...restProps}
	>
		{@render children?.()}
	</button>
{/if}
