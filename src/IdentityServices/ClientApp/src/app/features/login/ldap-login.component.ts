import { Component, OnInit, inject, ChangeDetectionStrategy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { TranslatePipe, TranslateService } from '@ngx-translate/core';
import { AuthCardComponent } from '../../shared/components/auth-card/auth-card.component';
import { AuthApiService } from '../../core/services/auth-api.service';
import { LdapLoginRequest } from '../../core/models/login.models';
import { httpErrorText, LDAP_MESSAGES, serverMessageText } from '../../core/utils/server-message';

@Component({
  selector: 'app-ldap-login',
  standalone: true,
  imports: [
    CommonModule,
    FormsModule,
    TranslatePipe,
    AuthCardComponent
  ],
  templateUrl: './ldap-login.component.html',
  changeDetection: ChangeDetectionStrategy.Eager,
  styleUrl: './ldap-login.component.scss'
})
export class LdapLoginComponent implements OnInit {
  private route = inject(ActivatedRoute);
  private router = inject(Router);
  private authApi = inject(AuthApiService);
  private translate = inject(TranslateService);

  // Route params
  scheme = '';
  providerName = '';
  returnUrl = '';
  tenantId = 'System';

  // Form data
  username = '';
  password = '';

  // State
  submitting = false;
  errorMessage?: string;

  ngOnInit(): void {
    this.tenantId = this.route.snapshot.params['tenantId'] || 'System';
    this.scheme = this.route.snapshot.queryParams['scheme'] || '';
    this.providerName = this.route.snapshot.queryParams['name'] || this.scheme;
    this.returnUrl = this.route.snapshot.queryParams['returnUrl'] || '';

    if (!this.scheme) {
      this.errorMessage = this.translate.instant('LDAP_LOGIN.ERROR_INVALID_PROVIDER');
    }
  }

  onSubmit(): void {
    if (!this.username || !this.password) {
      this.errorMessage = this.translate.instant('LOGIN.ERROR_ENTER_CREDENTIALS');
      return;
    }

    this.submitting = true;
    this.errorMessage = undefined;

    const request: LdapLoginRequest = {
      scheme: this.scheme,
      username: this.username,
      password: this.password,
      returnUrl: this.returnUrl
    };

    this.authApi.ldapLogin(request).subscribe({
      next: (result) => {
        this.submitting = false;
        if (result.success && result.redirectUrl) {
          window.location.href = result.redirectUrl;
        } else {
          // A failed bind ("Invalid username or password") ends in the translated "check your username
          // and password" text; a directory text the map does not know is shown as the server sends it.
          this.errorMessage = serverMessageText(this.translate, result.errorMessage, LDAP_MESSAGES, 'LDAP_LOGIN.ERROR_AUTH_FAILED');
        }
      },
      error: (error: unknown) => {
        this.submitting = false;
        this.errorMessage = httpErrorText(this.translate, error, LDAP_MESSAGES, 'LDAP_LOGIN.ERROR_AUTH_GENERIC');
      }
    });
  }

  onCancel(): void {
    this.router.navigate(['/', this.tenantId, 'login'], {
      queryParams: { ReturnUrl: this.returnUrl }
    });
  }
}
