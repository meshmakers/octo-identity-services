import { TestBed } from '@angular/core/testing';
import { ActivatedRoute } from '@angular/router';
import { provideTranslateService, TranslateService } from '@ngx-translate/core';
import { Observable, of, throwError } from 'rxjs';
import en from '../../../assets/i18n/en.json';
import { ErrorComponent } from './error.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { ErrorContext } from '../../core/models/error.models';

/**
 * AB#8544: the error page explains an OAuth error in one sentence-case sentence, shows an error id
 * for support in a copyable field and offers one primary way back (to the application when the
 * server resolved its ClientUri, else to sign-in) - never raw server or exception text in the body.
 */
describe('ErrorComponent on the sign-in card (AB#8544)', () => {
  afterEach(() => TestBed.resetTestingModule());

  function create(queryParams: Record<string, string>, lookup?: Observable<ErrorContext>) {
    const getErrorContext = vi.fn().mockReturnValue(lookup ?? of({}));
    TestBed.configureTestingModule({
      imports: [ErrorComponent],
      providers: [
        provideTranslateService(),
        { provide: AuthApiService, useValue: { getErrorContext } },
        { provide: ActivatedRoute, useValue: { snapshot: { queryParams, params: { tenantId: 'meshtest' } } } }
      ]
    });
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    const fixture = TestBed.createComponent(ErrorComponent);
    fixture.detectChanges();
    return { fixture, getErrorContext };
  }

  const el = (fixture: { nativeElement: HTMLElement }, id: string) =>
    fixture.nativeElement.querySelector(`[data-testid="${id}"]`) as HTMLElement | null;
  const message = (fixture: { nativeElement: HTMLElement }) => el(fixture, 'error-message')?.textContent?.trim();
  const supportField = (fixture: { nativeElement: HTMLElement }) =>
    fixture.nativeElement.querySelector('#error-support-id') as HTMLInputElement | null;

  it('explains invalid_client from the resolved context and offers the application as the primary way back', () => {
    const { fixture, getErrorContext } = create({ errorId: 'abc123' }, of({
      kind: 'generic',
      error: 'invalid_client',
      activityId: '00-trace-01',
      clientName: 'Refinery Studio',
      clientUrl: 'https://studio.example.test/'
    }));
    fixture.detectChanges();

    expect(getErrorContext).toHaveBeenCalledWith('abc123');
    expect(message(fixture)).toBe(en.ERROR_PAGE.MSG_OAUTH_INVALID_CLIENT);
    expect(supportField(fixture)?.value).toBe('00-trace-01');
    expect(supportField(fixture)?.readOnly).toBe(true);
    const primary = el(fixture, 'error-primary') as HTMLAnchorElement;
    expect(primary.getAttribute('href')).toBe('https://studio.example.test/');
    expect(primary.textContent).toContain('Refinery Studio');
    expect(fixture.nativeElement.querySelector('.auth-links a')?.getAttribute('href')).toBe('/meshtest/login');
  });

  it('explains access_denied in a sentence without showing the raw code', () => {
    const { fixture } = create({ errorId: 'e1' }, of({ kind: 'generic', error: 'access_denied' }));
    fixture.detectChanges();

    expect(message(fixture)).toBe(en.ERROR_PAGE.MSG_OAUTH_ACCESS_DENIED);
    expect(fixture.nativeElement.textContent).not.toContain('access_denied');
    expect(el(fixture, 'error-primary')?.getAttribute('href')).toBe('/meshtest/login');
  });

  it('shows the generic sentence and the error id when the error id is unknown', () => {
    const { fixture } = create({ errorId: 'unknown-id' }, throwError(() => new Error('404')));
    fixture.detectChanges();

    expect(message(fixture)).toBe(en.ERROR_PAGE.MSG_GENERIC);
    expect(supportField(fixture)?.value).toBe('unknown-id');
    expect(el(fixture, 'error-primary')?.getAttribute('href')).toBe('/meshtest/login');
  });

  it('translates a known external-login sentence of the callback', () => {
    const { fixture, getErrorContext } = create({ error: 'Self-registration is not allowed for this provider' });

    expect(getErrorContext).not.toHaveBeenCalled();
    expect(message(fixture)).toBe(en.ERROR_PAGE.MSG_NO_SELF_REGISTRATION);
    expect(supportField(fixture)).toBeNull();
  });

  it('never puts unmapped server or exception text into the DOM', () => {
    const raw = 'System.InvalidOperationException: Sequence contains no elements';
    const description = 'Stack trace at Meshmakers.Octo.Internal.Foo()';
    const { fixture } = create({ error: raw, error_description: description, requestId: 'req-42' });

    expect(message(fixture)).toBe(en.ERROR_PAGE.MSG_GENERIC);
    const dom = (fixture.nativeElement as HTMLElement).innerHTML;
    expect(dom).not.toContain('InvalidOperationException');
    expect(dom).not.toContain('Sequence contains no elements');
    expect(dom).not.toContain('Meshmakers.Octo.Internal');
    expect(fixture.nativeElement.querySelector('details')).toBeNull();
    expect(supportField(fixture)?.value).toBe('req-42');
  });

  it('keeps an unmapped OAuth code and its description out of the DOM of the resolved context', () => {
    const { fixture } = create({ errorId: 'e3' }, of({
      kind: 'generic',
      error: 'server_error_internal_xyz',
      errorDescription: 'NullReferenceException in TokenService',
      clientId: 'internal-client'
    }));
    fixture.detectChanges();

    expect(message(fixture)).toBe(en.ERROR_PAGE.MSG_GENERIC);
    const dom = (fixture.nativeElement as HTMLElement).innerHTML;
    expect(dom).not.toContain('server_error_internal_xyz');
    expect(dom).not.toContain('NullReferenceException');
    expect(supportField(fixture)?.value).toBe('e3');
  });

  it('keeps the configuration copy for a client that is not registered', () => {
    const { fixture } = create({ errorId: 'e2' }, of({ kind: 'clientNotRegistered', clientId: 'octo-cli' }));
    fixture.detectChanges();

    expect(fixture.nativeElement.querySelector('h1')?.textContent).toContain(en.ERROR_PAGE.TITLE_CLIENT_NOT_REGISTERED);
    expect(message(fixture)).toContain('octo-cli');
    expect(message(fixture)).toContain('meshtest');
    expect(el(fixture, 'error-hint')?.textContent).toContain(en.ERROR_PAGE.HINT_CONFIG);
  });

  it('copies the error id to the clipboard and says so', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const { fixture } = create({ requestId: 'req-7' });

    (el(fixture, 'error-copy') as HTMLButtonElement).click();
    await Promise.resolve();
    fixture.detectChanges();

    expect(writeText).toHaveBeenCalledWith('req-7');
    expect(fixture.nativeElement.querySelector('.error-support__status')?.textContent).toContain(en.ERROR_PAGE.COPIED);
  });

  it('renders on the sign-in card', () => {
    const { fixture } = create({});
    expect(fixture.nativeElement.querySelector('app-auth-card .auth-card')).not.toBeNull();
    expect(supportField(fixture)).toBeNull();
  });
});
