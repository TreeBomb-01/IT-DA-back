package com.treebomb.itda.controller.auth;

import com.treebomb.itda.service.auth.EmailVerificationService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth/email")
@RequiredArgsConstructor
public class EmailVerificationController {

    private final EmailVerificationService emailVerificationService;

    @PostMapping("/send")
    public ResponseEntity<?> send(@RequestParam String email) {
        emailVerificationService.sendCode(email);
        return ResponseEntity.ok().body("인증 코드가 발송되었습니다.");
    }

    @PostMapping("/verify")
    public ResponseEntity<?> verify(@RequestParam String email, @RequestParam String code) {
        boolean ok = emailVerificationService.verify(email, code);
        if (ok) return ResponseEntity.ok().body("이메일 인증 성공");
        return ResponseEntity.badRequest().body("이메일 인증 실패");
    }
}
