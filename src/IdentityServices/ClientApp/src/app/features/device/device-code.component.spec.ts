import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router } from '@angular/router';
import { provideTranslateService } from '@ngx-translate/core';
import { DeviceCodeComponent } from './device-code.component';

/**
 * AB#10983: browsers must not autofill a saved e-mail address or username into the user code field.
 * Chrome's password manager ignores autocomplete="off" and treats a field named "userCode" as a
 * username field, so the field is a one-time code with a neutral name and the password-manager opt-outs.
 */
describe('DeviceCodeComponent user code field (AB#10983)', () => {
  const navigate = vi.fn();

  function create(queryParams: Record<string, string> = {}) {
    TestBed.resetTestingModule();
    navigate.mockReset();
    TestBed.configureTestingModule({
      imports: [DeviceCodeComponent],
      providers: [
        provideTranslateService(),
        { provide: Router, useValue: { navigate } },
        { provide: ActivatedRoute, useValue: { snapshot: { queryParams, params: { tenantId: 'octosystem' } } } }
      ]
    });
    const fixture = TestBed.createComponent(DeviceCodeComponent);
    fixture.detectChanges();
    return fixture;
  }

  function codeInput(fixture: ReturnType<typeof create>): HTMLInputElement {
    return fixture.nativeElement.querySelector('input.user-code-input') as HTMLInputElement;
  }

  it('marks the field as a one-time code that password managers skip', () => {
    const input = codeInput(create());
    expect(input.getAttribute('autocomplete')).toBe('one-time-code');
    expect(input.getAttribute('autocapitalize')).toBe('off');
    expect(input.getAttribute('spellcheck')).toBe('false');
    expect(input.hasAttribute('data-1p-ignore')).toBe(true);
    expect(input.getAttribute('data-lpignore')).toBe('true');
  });

  it('gives the field a name and id that do not look like a username or e-mail field', () => {
    const fixture = create();
    const input = codeInput(fixture);
    expect(input.name).toBe('deviceVerificationCode');
    expect(input.id).toBe('deviceVerificationCode');
    expect((fixture.nativeElement as HTMLElement).querySelector('label')?.getAttribute('for')).toBe('deviceVerificationCode');
  });

  it('still takes the code from the query parameter and forwards it unchanged', () => {
    const fixture = create({ userCode: 'abcd-1234' });
    expect(fixture.componentInstance.userCode).toBe('ABCD-1234');
    expect(navigate).toHaveBeenCalledWith(
      ['/', 'octosystem', 'device', 'confirm'],
      { queryParams: { userCode: 'ABCD-1234' } }
    );
  });
});
