<#--
  Code form of the email OTP authenticator. EmailAuthenticatorForm reads the emailCode field and
  the presence of the resend or cancel parameter.

  The form is rendered with the macros of the keycloak.v2 login theme (field.ftl, buttons.ftl),
  as login-otp.ftl does, when the active theme provides them. Themes derived from base or
  keycloak (v1) have neither the macros nor the keycloak.v2 classes: they get the markup of
  those themes instead. A login theme therefore does not need its own copy of this template.
-->
<#import "template.ftl" as layout>
<#assign fieldTemplate = .get_optional_template("field.ftl")>
<#assign buttonsTemplate = .get_optional_template("buttons.ftl")>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('emailCode'); section>
    <#if section="header">
        ${msg("doLogIn")}
    <#elseif section="form">
        <#if fieldTemplate.exists && buttonsTemplate.exists>
            <#assign field = fieldTemplate.import()>
            <#assign buttons = buttonsTemplate.import()>
            <form id="kc-otp-login-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
                <@field.input name="emailCode" label=msg("emailOtpForm") autocomplete="one-time-code" autofocus=true />
                <@buttons.actionGroup>
                    <@buttons.button id="kc-login" name="login" label="doLogIn" />
                    <@buttons.button id="kc-resend" name="resend" label="resendCode" type="secondary" value="true" />
                    <@buttons.button id="kc-cancel" name="cancel" label="doCancel" type="secondary" value="true" />
                </@buttons.actionGroup>
            </form>
        <#else>
            <form id="kc-otp-login-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
                <div class="${properties.kcFormGroupClass!}">
                    <div class="${properties.kcLabelWrapperClass!}">
                        <label for="emailCode" class="${properties.kcLabelClass!}">${msg("emailOtpForm")}</label>
                    </div>

                    <div class="${properties.kcInputWrapperClass!}">
                        <input id="emailCode" name="emailCode" autocomplete="one-time-code" inputmode="numeric" type="text"
                               class="${properties.kcInputClass!}" autofocus
                               aria-invalid="<#if messagesPerField.existsError('emailCode')>true</#if>"/>

                        <#if messagesPerField.existsError('emailCode')>
                            <span id="input-error-otp-code" class="${properties.kcInputErrorMessageClass!}" aria-live="polite">
                                ${kcSanitize(messagesPerField.get('emailCode'))?no_esc}
                            </span>
                        </#if>
                    </div>
                </div>

                <div class="${properties.kcFormGroupClass!}">
                    <div id="kc-form-buttons">
                        <div class="${properties.kcFormButtonsWrapperClass!}">
                            <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonLargeClass!}" name="login" id="kc-login" type="submit" value="${msg("doLogIn")}"/>
                            <input class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonLargeClass!}" name="resend" id="kc-resend" type="submit" value="${msg("resendCode")}"/>
                            <input class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonLargeClass!}" name="cancel" id="kc-cancel" type="submit" value="${msg("doCancel")}"/>
                        </div>
                    </div>
                </div>
            </form>
        </#if>
    </#if>
</@layout.registrationLayout>
