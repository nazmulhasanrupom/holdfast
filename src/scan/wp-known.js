// Holes that every check knows, also without a Wordfence key. Only holes that are proven and used in
// attacks belong here. The feed has the rest, and a hole found in both is shown once.
//
// type: plugin, theme or core. slug: the folder name. name: the "Plugin Name" of the header.
// ranges and fixed: as in the Wordfence feed.
export const KNOWN_HOLES = [
  {
    // A stranger can upload a PHP file through an Elementor Pro form and run it.
    type: 'plugin',
    slug: 'elementor-pro',
    name: 'Elementor Pro',
    cve: 'CVE-2026-32475',
    title: 'Elementor Pro <= 4.2.1: a stranger can upload and run files through a form',
    rating: 'critical',
    score: null,
    ranges: [{ from: '*', fromInclusive: true, to: '4.2.1', toInclusive: true }],
    fixed: ['4.2.2'],
    link: 'https://www.cve.org/CVERecord?id=CVE-2026-32475',
    copyright: '',
  },
];
