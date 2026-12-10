/**
 * Shared page chrome: the brand header, the navigation bar and the footer,
 * written once here and mounted on every page. A page keeps only its own
 * controls in a `<div class="bar-config">`, which is moved into the nav bar.
 */
import logoUrl from './zknox-logo.png';

const SITE = 'https://zknox.com';
const NETWORK = 'Sepolia';

const PAGES = [
    { href: 'create-account.html', label: 'Create Account' },
    { href: 'send-tx.html',        label: 'Send Transaction' },
];

function el(html) {
    const t = document.createElement('template');
    t.innerHTML = html.trim();
    return t.content.firstElementChild;
}

function currentPage() {
    const file = location.pathname.split('/').pop();
    return file === '' ? 'create-account.html' : file;
}

function mount() {
    const page = currentPage();

    const header = el(`
        <header class="brand">
            <a class="brand-logo" href="${SITE}" target="_blank" rel="noopener">
                <img src="${logoUrl}" alt="ZKNOX">
            </a>
            <span class="brand-name">ZKNOX Bunker Mode</span>
            <span class="brand-net">${NETWORK}</span>
        </header>`);

    const nav = PAGES.map(p =>
        `<a href="${p.href}"${p.href === page ? ' class="active"' : ''}>${p.label}</a>`
    ).join('');
    const topBar = el(`<div class="top-bar"><nav>${nav}</nav></div>`);

    // The page's own controls, if any, go to the right of the nav
    const config = document.querySelector('.bar-config');
    if (config) topBar.appendChild(config);

    const footer = el(`
        <footer class="site-footer">
            <a href="docs.html">Documentation</a>
            <span>&middot;</span>
            <a href="${SITE}" target="_blank" rel="noopener">ZKNOX</a>
        </footer>`);

    document.body.prepend(topBar);
    document.body.prepend(header);
    document.body.appendChild(footer);
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount);
} else {
    mount();
}
