package com.treebomb.itda.controller.auth;

import com.treebomb.itda.dto.auth.SignupRequest;
import com.treebomb.itda.repository.MembersRepository;
import com.treebomb.itda.service.auth.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final MembersRepository memberRepository;
    private final AuthService authservice;


    @PostMapping("/signup")
    public ResponseEntity<?> signup(@Valid @RequestBody SignupRequest request, HttpServletRequest http){
        authservice.signup(request, http.getHeader("User-Agent"), http.getRemoteAddr());
        return ResponseEntity.ok(Map.of("message", "가입 완료"));
    }

}
