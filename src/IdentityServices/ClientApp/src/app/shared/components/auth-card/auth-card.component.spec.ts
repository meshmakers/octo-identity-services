import { AuthCardComponent } from './auth-card.component';

/**
 * AB#8537 (AC6, contrast): the selected language segment is painted with the solid accent and its paired
 * text token (--theme-text-on-accent), like the octo-ui segmented toggle. Accent text on the subtle accent
 * tint measured 4.33:1 in light mode, below the ui-concept §6.2 target of 4.5:1 for secondary text.
 */
describe('AuthCardComponent language switch styles (AB#8537)', () => {
  // Component styles without comments, emulated-encapsulation attributes and build placeholders.
  const css = ((AuthCardComponent as unknown as { ɵcmp: { styles: string[] } }).ɵcmp.styles ?? [])
    .join('\n')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\[_ng(?:content|host)-[^\]]*\]/g, '')
    // The test build marks every custom-property prefix with a %NS% placeholder.
    .replace(/%NS%/g, '');

  /** Body of the first plain rule whose selector list contains exactly the given selector. */
  function ruleBody(selector: string): string {
    for (const chunk of css.split('}')) {
      const [selectors, body] = chunk.split('{');
      if (body !== undefined && selectors.split(',').some((s) => s.trim() === selector)) {
        return body;
      }
    }
    return '';
  }

  it('finds the component styles', () => {
    expect(css).toContain('.auth-card__lang-option');
  });

  it('paints the selected segment with the solid accent and the on-accent text token', () => {
    const body = ruleBody('.auth-card__lang-option--active');
    expect(body).toMatch(/background:\s*var\(--theme-accent\)/);
    expect(body).toMatch(/color:\s*var\(--theme-text-on-accent\)/);
    expect(body).not.toMatch(/--theme-accent-subtle|--theme-text-accent/);
  });

  it('keeps the selected colours on hover', () => {
    const body = ruleBody('.auth-card__lang-option--active:hover');
    expect(body).toMatch(/color:\s*var\(--theme-text-on-accent\)/);
  });

  it('draws the focus ring of the selected segment in the on-accent colour', () => {
    const body = ruleBody('.auth-card__lang-option--active:focus-visible');
    expect(body).toMatch(/outline-color:\s*var\(--theme-text-on-accent\)/);
  });
});
