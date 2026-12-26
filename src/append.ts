/** `target.push(...items)` overflows the stack when a hostile file holds a hundred thousand of them. */
export function append<T>(target: T[], ...lists: T[][]): void {
  for (const list of lists) for (const item of list) target.push(item);
}
