import { TestBed } from '@angular/core/testing';
import { ActivatedRoute } from '@angular/router';
import { provideTranslateService, TranslateService } from '@ngx-translate/core';
import { NEVER, of } from 'rxjs';
import en from '../../../assets/i18n/en.json';
import { LogoutComponent } from './logout.component';
import { LoggedOutComponent } from './logged-out.component';
import { AuthApiService } from '../../core/services/auth-api.service';

/**
 * AB#8544: logout confirmation and logged-out page on the sign-in card, with a clear way back.
 * The logout flow itself (context lookup, logout call, sign-out iframe, redirect) is unchanged.
 */
describe('Logout pages on the sign-in card (AB#8544)', () => {
  afterEach(() => TestBed.resetTestingModule());

  function setup(component: typeof LogoutComponent | typeof LoggedOutComponent, queryParams: Record<string, string>,
    authApi: Partial<Record<keyof AuthApiService, unknown>> = {}) {
    TestBed.configureTestingModule({
      imports: [component],
      providers: [
        provideTranslateService(),
        { provide: AuthApiService, useValue: authApi },
        { provide: ActivatedRoute, useValue: { snapshot: { queryParams, params: { tenantId: 'meshtest' } } } }
      ]
    });
    const translate = TestBed.inject(TranslateService);
    translate.setTranslation('en', en);
    translate.use('en');
    const fixture = TestBed.createComponent(component as typeof LogoutComponent);
    fixture.detectChanges();
    return fixture;
  }

  const el = (fixture: { nativeElement: HTMLElement }, id: string) =>
    fixture.nativeElement.querySelector(`[data-testid="${id}"]`) as HTMLElement | null;

  describe('LogoutComponent', () => {
    it('asks to confirm, names the client and offers sign out and cancel', () => {
      const getLogoutContext = vi.fn().mockReturnValue(of({ showLogoutPrompt: true, clientName: 'Refinery Studio' }));
      const fixture = setup(LogoutComponent, { logoutId: 'L1' }, { getLogoutContext, logout: vi.fn().mockReturnValue(NEVER) });

      expect(getLogoutContext).toHaveBeenCalledWith('L1');
      expect(fixture.nativeElement.querySelector('app-auth-card h1')?.textContent).toContain(en.LOGOUT.TITLE);
      expect(el(fixture, 'logout-client')?.textContent).toContain('Refinery Studio');
      expect(el(fixture, 'logout-confirm')?.textContent).toContain(en.LOGOUT.SIGN_OUT);
      expect(el(fixture, 'logout-cancel')).not.toBeNull();
    });

    it('calls logout with the logout id on confirm and shows the busy state', () => {
      const logout = vi.fn().mockReturnValue(NEVER);
      const fixture = setup(LogoutComponent, { logoutId: 'L2' },
        { getLogoutContext: vi.fn().mockReturnValue(of({ showLogoutPrompt: true })), logout });

      (el(fixture, 'logout-confirm') as HTMLButtonElement).click();
      fixture.detectChanges();

      expect(logout).toHaveBeenCalledWith({ logoutId: 'L2' });
      expect(el(fixture, 'logout-confirm')?.getAttribute('aria-busy')).toBe('true');
      expect((el(fixture, 'logout-cancel') as HTMLButtonElement).disabled).toBe(true);
    });

    it('signs out without a prompt when the server says none is needed', () => {
      const logout = vi.fn().mockReturnValue(NEVER);
      setup(LogoutComponent, { logoutId: 'L3' },
        { getLogoutContext: vi.fn().mockReturnValue(of({ showLogoutPrompt: false })), logout });

      expect(logout).toHaveBeenCalledWith({ logoutId: 'L3' });
    });
  });

  describe('LoggedOutComponent', () => {
    it('offers the return address as the primary way back and sign-in as a link', () => {
      const fixture = setup(LoggedOutComponent, { returnUri: 'https://studio.example.test/' });

      expect(el(fixture, 'logged-out-return')?.getAttribute('href')).toBe('https://studio.example.test/');
      expect(el(fixture, 'logged-out-return')?.classList).toContain('auth-btn--primary');
      expect(el(fixture, 'logged-out-sign-in')?.getAttribute('href')).toBe('/meshtest/login');
    });

    it('makes sign-in the primary action without a return address', () => {
      const fixture = setup(LoggedOutComponent, {});

      expect(el(fixture, 'logged-out-return')).toBeNull();
      expect(el(fixture, 'logged-out-sign-in')?.classList).toContain('auth-btn--primary');
      expect(fixture.nativeElement.textContent).toContain(en.LOGGED_OUT.MESSAGE);
    });
  });
});
