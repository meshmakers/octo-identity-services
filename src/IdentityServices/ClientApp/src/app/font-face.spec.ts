import angularJson from '../../angular.json';

/**
 * AB#8541: the sign-in pages load their fonts from the identity service, never from Google.
 * The build takes the self-hosted @font-face rules and their OFL licences from @meshmakers/octo-theme.
 */
describe('self-hosted fonts', () => {
  const build = (Object.values(angularJson.projects)[0] as any).architect.build.options;

  it('the global styles start with the octo-theme fonts', () => {
    expect(build.styles[0]).toBe('node_modules/@meshmakers/octo-theme/fonts/fonts.css');
  });

  it('the font licences are copied into the build output', () => {
    expect(build.assets).toContainEqual({
      glob: '*.txt',
      input: 'node_modules/@meshmakers/octo-theme/fonts/licenses',
      output: 'licenses',
    });
  });
});
