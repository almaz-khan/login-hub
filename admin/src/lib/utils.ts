// shadcn-svelte's helpers for its components (src/lib/components/ui)
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import { createTV } from 'tailwind-variants/lite';

/** Class names joined, the later Tailwind utility winning over an earlier one of its kind. */
export function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

/**
 * tailwind-variants' tv() for the components' variants, merging with the same tailwind-merge as cn(). Its lite
 * entry: the default one (since v4) bundles a second merger of its own, which this app would then ship twice.
 */
export const tv = createTV({ twMerge });

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type WithoutChild<T> = T extends { child?: any } ? Omit<T, 'child'> : T;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type WithoutChildren<T> = T extends { children?: any } ? Omit<T, 'children'> : T;
export type WithoutChildrenOrChild<T> = WithoutChildren<WithoutChild<T>>;
export type WithElementRef<T, U extends HTMLElement = HTMLElement> = T & { ref?: U | null };
