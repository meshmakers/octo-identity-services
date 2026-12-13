import en from '../assets/i18n/en.json';
import de from '../assets/i18n/de.json';

/**
 * en.json and de.json carry the same key set (AB#8542 AC "en/de key parity", reused by every later
 * story of Feature AB#8537 and AB#8538). A key that exists in one language only shows the raw key to
 * the users of the other.
 */
type Tree = { [key: string]: string | Tree };

function flatten(tree: Tree, prefix = ''): Map<string, string> {
  const result = new Map<string, string>();
  for (const [key, value] of Object.entries(tree)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') {
      result.set(path, value);
    } else {
      for (const [k, v] of flatten(value, path)) {
        result.set(k, v);
      }
    }
  }
  return result;
}

/** The {{param}} placeholders of a string, sorted. */
function placeholders(text: string): string[] {
  return [...text.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map(m => m[1]).sort();
}

describe('i18n en/de key parity (AB#8542)', () => {
  const enKeys = flatten(en as Tree);
  const deKeys = flatten(de as Tree);

  it('has every en key in de', () => {
    const missing = [...enKeys.keys()].filter(k => !deKeys.has(k));
    expect(missing).toEqual([]);
  });

  it('has every de key in en', () => {
    const missing = [...deKeys.keys()].filter(k => !enKeys.has(k));
    expect(missing).toEqual([]);
  });

  it('uses the same placeholders in both languages', () => {
    const differing = [...enKeys.entries()]
      .filter(([key, text]) => deKeys.has(key))
      .filter(([key, text]) => placeholders(text).join(',') !== placeholders(deKeys.get(key)!).join(','))
      .map(([key]) => key);
    expect(differing).toEqual([]);
  });

  it('has no empty strings', () => {
    const empty = [...enKeys.entries(), ...deKeys.entries()].filter(([, text]) => text.trim() === '').map(([k]) => k);
    expect(empty).toEqual([]);
  });

  it('uses the ellipsis character instead of three dots', () => {
    const dots = [...enKeys.entries(), ...deKeys.entries()].filter(([, text]) => text.includes('...')).map(([k]) => k);
    expect(dots).toEqual([]);
  });
});
