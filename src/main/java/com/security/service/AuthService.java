package com.security.service;


import com.security.config.JwtService;
import com.security.dto.AuthRequest;
import com.security.dto.AuthResponse;
import com.security.dto.RegisterRequest;
import com.security.entity.User;
import com.security.entity.passwordResetToken.PasswordResetToken;
import com.security.repository.UserRepository;

import com.security.repository.passwordResetTokenRepository.PasswordResetTokenRepository;
import com.security.utils.ValidationUtils;
import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

import static java.lang.StringTemplate.STR;


@Service
public class AuthService {

    private static final Logger logger = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final BCryptPasswordEncoder encoder;
    private final PasswordResetTokenRepository tokenRepository;
    private final JavaMailSender mailSender;


    @Autowired
    public AuthService(UserRepository userRepository, JwtService jwtService,
                       BCryptPasswordEncoder encoder, PasswordResetTokenRepository tokenRepository,
                       JavaMailSender mailSender) {
        this.userRepository = userRepository;
        this.jwtService = jwtService;
        this.encoder = encoder;
        this.tokenRepository = tokenRepository;
        this.mailSender = mailSender;
    }


    public void register(RegisterRequest registerRequest) {
        if (!ValidationUtils.isValidEmail(registerRequest.email())){
            throw new IllegalArgumentException("Invalid email format");
        }
        if (!ValidationUtils.isValidPassword(registerRequest.password())){
            throw new IllegalArgumentException("Invalid  Password");
        }
        var user = new User();
        user.setUsername(registerRequest.username());
        user.setPassword(encoder.encode(registerRequest.password()));
        user.setEmail(registerRequest.email());
        user.setRole("USER");
        user.setProvider("LOCAL");
        userRepository.save(user);
    }

    public AuthResponse login(AuthRequest request) {
        if (!ValidationUtils.isValidPassword(request.password())){
            throw new IllegalArgumentException("Invalid Password");
        }
        User user = userRepository.findByUsername(request.username())
                .orElseThrow(() -> new RuntimeException("Invalid Username"));
        if (!encoder.matches(request.password(), user.getPassword())) {
            throw new RuntimeException("Invalid password");
        }

        String token = jwtService.generateToken(request.username());
        return new AuthResponse(token);
    }

    public String requestPasswordReset(String username, String email) {
        Optional<User> userOpt = userRepository.findByUsername(username);
        if (userOpt.isEmpty() || !userOpt.get().getEmail().equals(email)) {
            throw new RuntimeException("Username or email is incorrect"); // General message for security (don't say which is incorrect)
        }
        User user = userOpt.get();

// If previous token exists, delete it (to avoid multiple tokens)
        tokenRepository.findAll().stream() // Simple, but use better query in production
                .filter(t -> t.getUser().getId().equals(user.getId()))
                .forEach(tokenRepository::delete);

        PasswordResetToken token = new PasswordResetToken(user);
        tokenRepository.save(token);
        return token.getToken(); // Return the token for the user to see
    }

    public void resetPassword(String token, String newPassword) {
        if (!ValidationUtils.isValidPassword(newPassword)) {
            throw new IllegalArgumentException("Invalid Password");
        }

        PasswordResetToken resetToken = tokenRepository.findByToken(token);
        if (resetToken == null || resetToken.isExpired()) {
            throw new RuntimeException("Invalid or expired token");
        }

        User user = resetToken.getUser();
        user.setPassword(encoder.encode(newPassword)); // Hash the new password with BCrypt
        userRepository.save(user);
        tokenRepository.delete(resetToken); // Invalidate the token
    }


    public AuthResponse handleOAuth2Login(OidcUser oidcUser) {
        logger.debug("Processing OAuth2 login for OidcUser: {}", oidcUser);

        if (oidcUser == null) {
            logger.error("OidcUser is null");
            throw new IllegalArgumentException("OAuth2 user cannot be null");
        }

        String email = oidcUser.getEmail();
        String oauthId = oidcUser.getSubject();

        if (email == null || email.isEmpty()) {
            logger.error("Email is null or empty for OidcUser: {}", oidcUser.getAttributes());
            throw new IllegalArgumentException("Email is required for OAuth2 login");
        }
        if (oauthId == null || oauthId.isEmpty()) {
            logger.error("OAuth ID (subject) is null or empty for OidcUser: {}", oidcUser.getAttributes());
            throw new IllegalArgumentException("OAuth ID is required for OAuth2 login");
        }

        logger.info("OAuth2 login: email={}, oauthId={}", email, oauthId);

        Optional<User> userOpt = userRepository.findByEmail(email);
        User user;
        if (userOpt.isEmpty()) {
            logger.info("Creating new user for email={}", email);
            user = new User();
            user.setUsername(STR."google_\{UUID.randomUUID().toString().substring(0, 8)}");
            user.setEmail(email);
            user.setRole("USER");
            user.setProvider("GOOGLE");
            user.setOauthId(oauthId);
            user.setPassword(encoder.encode("oauth2-dummy-password")); // تنظیم مقدار پیش‌فرض برای password
            userRepository.save(user);
        } else {
            user = userOpt.get();
            if (!"GOOGLE".equals(user.getProvider())) {
                logger.error("Email {} already registered with provider {}", email, user.getProvider());
                throw new RuntimeException("Email already registered with local provider");
            }
            logger.info("Existing user found for email={}", email);
        }

        String token = jwtService.generateToken(user.getUsername());
        logger.debug("Generated JWT for user {}: {}", user.getUsername(), token);
        return new AuthResponse(token);
    }

    public void requestPasswordResetEmail(String email) throws MessagingException {
        logger.info("Starting password reset email for email: {}", email);

        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            logger.warn("Email not found: {}", email);
            throw new RuntimeException("Email not found");
        }
        User user = userOpt.get();
        logger.debug("User found for email: {}", email);

        tokenRepository.findAll().stream()
                .filter(t -> t.getUser().getId().equals(user.getId()))
                .forEach(tokenRepository::delete);
        logger.debug("Deleted old tokens for user: {}", user.getUsername());

        PasswordResetToken token = new PasswordResetToken(user);
        tokenRepository.save(token);
        logger.debug("New token generated: {}", token.getToken());

        try {
            MimeMessage message = mailSender.createMimeMessage();
            MimeMessageHelper helper = new MimeMessageHelper(message, true);
            helper.setTo(email);
            helper.setSubject("Password Reset Request");
            String resetUrl = "http://localhost:3000/reset-password-email?token=" + token.getToken();
            helper.setText("Click this link to reset your password: <a href=\"" + resetUrl + "\">Reset Password</a>", true);
            mailSender.send(message);
            logger.info("Password reset email sent successfully to: {}", email);
        } catch (MessagingException e) {
            logger.error("Failed to send password reset email to {}: {}", email, e.getMessage(), e);
            throw e;
        } catch (Exception e) {
            logger.error("Unexpected error sending password reset email to {}: {}", email, e.getMessage(), e);
            throw new RuntimeException("Failed to send email", e);
        }
    }
}
