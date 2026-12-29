// Rewrites the address bar in place: no navigation, no history entry. The
// current state is kept because Blazor stores its own position in it.
export function replaceUrl(url) {
    window.history.replaceState(window.history.state, '', url);
}
