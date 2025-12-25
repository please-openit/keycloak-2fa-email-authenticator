package com.mesutpiskin.keycloak.auth.email;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.authentication.Authenticator;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.Errors;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.common.util.SecretGenerator;

import org.jboss.logging.Logger;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class EmailAuthenticator implements Authenticator {

    protected static final Logger logger = Logger.getLogger(EmailAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        generateAndSendEmailCode(context);
        
        // On vérifie immédiatement si le code est présent dans la requête
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        String enteredCode = formData.getFirst("email-otp");
        
        if (enteredCode != null && !enteredCode.isEmpty()) {
            // Le code est présent, on le vérifie
            validateCode(context, enteredCode);
        } else {
            // Pas de code fourni, on attend la prochaine requête
            context.attempted();
        }
    }

    private void generateAndSendEmailCode(AuthenticationFlowContext context) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        AuthenticationSessionModel session = context.getAuthenticationSession();

        if (session.getAuthNote(EmailConstants.CODE) != null) {
            // Le code existe déjà, on ne le renvoie pas
            return;
        }

        int length = EmailConstants.DEFAULT_LENGTH;
        int ttl = EmailConstants.DEFAULT_TTL;
        if (config != null) {
            // Récupération des valeurs de configuration
            length = Integer.parseInt(config.getConfig().get(EmailConstants.CODE_LENGTH));
            ttl = Integer.parseInt(config.getConfig().get(EmailConstants.CODE_TTL));
        }

        String code = SecretGenerator.getInstance().randomString(length, SecretGenerator.DIGITS);
        sendEmailWithCode(context.getSession(), context.getRealm(), context.getUser(), code, ttl);
        session.setAuthNote(EmailConstants.CODE, code);
        session.setAuthNote(EmailConstants.CODE_TTL, Long.toString(System.currentTimeMillis() + (ttl * 1000L)));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        String enteredCode = formData.getFirst("email-otp");
        
        if (enteredCode != null && !enteredCode.isEmpty()) {
            validateCode(context, enteredCode);
        } else {
            // Pas de code fourni
            context.attempted();
        }
    }

    private void validateCode(AuthenticationFlowContext context, String enteredCode) {
        UserModel userModel = context.getUser();
        AuthenticationSessionModel session = context.getAuthenticationSession();
        String code = session.getAuthNote(EmailConstants.CODE);
        String ttl = session.getAuthNote(EmailConstants.CODE_TTL);

        if (code == null) {
            // Pas de code généré
            logger.warnf("No email code found in session for user=%s", userModel.getUsername());
            context.attempted();
            return;
        }

        if (enteredCode.equals(code)) {
            if (Long.parseLong(ttl) < System.currentTimeMillis()) {
                // Code expiré
                context.getEvent().user(userModel).error(Errors.EXPIRED_CODE);
                resetEmailCode(context);
                context.failure(AuthenticationFlowError.EXPIRED_CODE);
            } else {
                // Code valide
                resetEmailCode(context);
                context.success();
            }
        } else {
            // Code invalide
            AuthenticationExecutionModel execution = context.getExecution();
            if (execution.isRequired()) {
                context.getEvent().user(userModel).error(Errors.INVALID_USER_CREDENTIALS);
                context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
            } else if (execution.isConditional() || execution.isAlternative()) {
                context.attempted();
            }
        }
    }

    private void resetEmailCode(AuthenticationFlowContext context) {
        context.getAuthenticationSession().removeAuthNote(EmailConstants.CODE);
        context.getAuthenticationSession().removeAuthNote(EmailConstants.CODE_TTL);
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return user.getEmail() != null;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // NOOP
    }

    @Override
    public void close() {
        // NOOP
    }

    private void sendEmailWithCode(KeycloakSession session, RealmModel realm, UserModel user, String code, int ttl) {
        if (user.getEmail() == null) {
            logger.warnf("Could not send access code email due to missing email. realm=%s user=%s", realm.getId(), user.getUsername());
            throw new AuthenticationFlowException(AuthenticationFlowError.INVALID_USER);
        }

        Map<String, Object> mailBodyAttributes = new HashMap<>();
        mailBodyAttributes.put("username", user.getUsername());
        mailBodyAttributes.put("code", code);
        mailBodyAttributes.put("ttl", ttl);

        String realmName = realm.getDisplayName() != null ? realm.getDisplayName() : realm.getName();
        List<Object> subjectParams = List.of(realmName);
        try {
            EmailTemplateProvider emailProvider = session.getProvider(EmailTemplateProvider.class);
            emailProvider.setRealm(realm);
            emailProvider.setUser(user);
            emailProvider.send("emailCodeSubject", subjectParams, "code-email.ftl", mailBodyAttributes);
        } catch (EmailException eex) {
            logger.errorf(eex, "Failed to send access code email. realm=%s user=%s", realm.getId(), user.getUsername());
        }
    }
}
