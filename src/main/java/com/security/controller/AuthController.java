package com.security.controller;


import com.security.dto.AuthRequest;
import com.security.dto.AuthResponse;
import com.security.dto.RegisterRequest;
import com.security.dto.forgotPassword.ForgotPasswordRequest;
import com.security.dto.forgotPassword.ResetPasswordRequest;
import com.security.dto.gmailDto.ForgotPasswordEmailRequest;
import com.security.service.AuthService;
import com.security.utils.ValidationUtils;
import jakarta.mail.MessagingException;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")

public class AuthController {
    private static final Logger logger = LoggerFactory.getLogger(AuthService.class);

    private final AuthService authService;


    @Autowired
    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest request) {
        if (request.email() == null || request.email().isEmpty()) {
            return ResponseEntity.badRequest().body("Email is required");
        }
        authService.register(request);
        return ResponseEntity.ok("User registered successfully");
    }



    @PostMapping("/login")
    public AuthResponse login(@Valid @RequestBody AuthRequest request) {
if (!ValidationUtils.isValidPassword(request.password())){
    throw new IllegalArgumentException("Password does not meet criteria");
}
        return authService.login(request);
    }



    @PostMapping("/forgot-password")
    public ResponseEntity<String> forgotPassword(@RequestBody ForgotPasswordRequest request) {
        String token = authService.requestPasswordReset(request.getUsername(), request.getEmail());
        return ResponseEntity.ok("Token generated: " + token + " - enter it to change password.");
    }

    @PostMapping("/reset-password")
    public ResponseEntity<String> resetPassword(@RequestBody ResetPasswordRequest request) {
        authService.resetPassword(request.getToken(), request.getNewPassword());
        return ResponseEntity.ok("Password changed successfully.");
    }



    @PostMapping("/forgot-password-email")
    public ResponseEntity<String> forgotPasswordEmail(@RequestBody ForgotPasswordEmailRequest request) {
        try {
            authService.requestPasswordResetEmail(request.getEmail());
            return ResponseEntity.ok("Reset link sent to your email.");
        } catch (MessagingException e) {
            logger.error("MessagingException in forgotPasswordEmail: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Failed to send reset email. Please check your configuration.");
        } catch (RuntimeException e) {
            logger.error("RuntimeException in forgotPasswordEmail: {}", e.getMessage(), e);
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Unexpected exception in forgotPasswordEmail: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("An unexpected error occurred.");
        }
    }

}




