import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router } from '@angular/router';
import { provideTranslateService } from '@ngx-translate/core';
import { of } from 'rxjs';
import { LoginComponent } from './login.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { ExternalProvider, LoginContext } from '../../core/models/login.models';

/**
 * AB#8542 (Odin's decision on the tab order): the EN/DE switch sits in the card foot next to the theme
 * switch, so DOM order = visual order and the keyboard reaches the form first:
 * username -> password -> remember me -> sign in -> external providers -> links -> language -> theme.
 * The empty username field gets the focus when the form appears, unless another field already has it.
 */
describe('LoginComponent keyboard order and autofocus (AB#8542)', () => {
  const google: ExternalProvider = { scheme: 'Google', displayName: 'Google', isLdap: false, isParentTenant: false };

  const context: LoginContext = {
    returnUrl: '',
    externalProviders: [google],
    allowRememberLogin: true,
    enableLocalLogin: true,
    isAuthenticated: false,
    setupRequired: false,
    tenantUnavailable: false
  };

  afterEach(() => {
    TestBed.resetTestingModule();
    document.body.innerHTML = '';
  });

  function create() {
    TestBed.configureTestingModule({
      imports: [LoginComponent],
      providers: [
        provideTranslateService(),
        { provide: Router, useValue: { navigate: vi.fn() } },
        { provide: AuthApiService, useValue: { getLoginContext: vi.fn().mockReturnValue(of(context)) } },
        { provide: ActivatedRoute, useValue: { snapshot: { queryParams: {}, params: { tenantId: 'meshtest' } } } }
      ]
    });
    const fixture = TestBed.createComponent(LoginComponent);
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();
    return fixture;
  }

  /**
   * Every element the keyboard can reach, in DOM order (roving tab stops count once). Links count without
   * href: the stub router of this spec renders routerLink anchors without one, the app with one.
   */
  function tabStops(root: HTMLElement): HTMLElement[] {
    return Array.from(root.querySelectorAll<HTMLElement>('input, button, a, [tabindex]'))
      .filter(el => el.getAttribute('tabindex') !== '-1');
  }

  function describeStop(el: HTMLElement): string {
    if (el.id) {
      return `#${el.id}`;
    }
    if (el.closest('.auth-card__lang')) {
      return `lang:${el.getAttribute('lang')}`;
    }
    if (el.closest('app-theme-toggle')) {
      return 'theme';
    }
    if (el.closest('app-external-provider-button')) {
      return 'provider';
    }
    if (el.tagName === 'BUTTON' && el.getAttribute('type') === 'submit') {
      return 'submit';
    }
    if (el.tagName === 'A') {
      return 'link';
    }
    return el.tagName.toLowerCase();
  }

  it('reaches the form first and the language and theme switches last', () => {
    const fixture = create();

    const order = tabStops(fixture.nativeElement).map(describeStop);

    expect(order).toEqual([
      '#username', '#password', '#rememberLogin', 'submit', 'provider', 'link', 'lang:en', 'lang:de', 'theme'
    ]);
  });

  it('renders the language switch in the card foot, not in the head', () => {
    const fixture = create();
    const root: HTMLElement = fixture.nativeElement;

    expect(root.querySelector('.auth-card__head .auth-card__lang')).toBeNull();
    expect(root.querySelector('.auth-card__foot .auth-card__lang')).not.toBeNull();
  });

  it('focuses the empty username field when the form appears', () => {
    const fixture = create();

    expect(document.activeElement).toBe(fixture.nativeElement.querySelector('#username'));
  });

  it('leaves the focus where it is when another field already has it', () => {
    const elsewhere = document.createElement('input');
    document.body.appendChild(elsewhere);
    elsewhere.focus();

    const fixture = create();

    expect(document.activeElement).toBe(elsewhere);
    expect(document.activeElement).not.toBe(fixture.nativeElement.querySelector('#username'));
  });
});
