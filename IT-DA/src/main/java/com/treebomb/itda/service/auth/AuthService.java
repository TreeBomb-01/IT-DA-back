package com.treebomb.itda.service.auth;

import com.fasterxml.jackson.core.type.TypeReference;
import com.treebomb.itda.dto.auth.SignupRequest;
import com.treebomb.itda.entity.members.Members;
import com.treebomb.itda.repository.MembersRepository;
import jakarta.transaction.Transactional;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.client.HttpClientErrorException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
@ResponseStatus(HttpStatus.BAD_REQUEST)
public class AuthService {

    private final StringRedisTemplate redis;
    private final MembersRepository membersRepository;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final PasswordEncoder pe;


    @Transactional
    public void signup(SignupRequest request, String uaNow, String ipNow) {
        final String email = request.email().trim().toLowerCase(Locale.ROOT); //<- Locale.ROOT 뭔지 찾아봐야함
        final String key = "email:verify:ok:" + request.ticket();

        String json = redis.opsForValue().get(key);
        if (json == null) {
            throw new HttpClientErrorException(HttpStatus.BAD_REQUEST, "인증 티켓 없음/만료");
        }

        Map<String, Object> payload;
        try {
            payload = objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception e) {
            throw new HttpClientErrorException(HttpStatus.BAD_REQUEST, "티켓 형식 오류");
        }


        String emailFromTicket = (String) payload.get("email");
        String purpose = (String) payload.get("purpose");

        if (!"signup".equals(purpose)) {
            throw new HttpClientErrorException(HttpStatus.BAD_REQUEST, "잘못된 티켓 목적");
        }
        if (!email.equalsIgnoreCase(emailFromTicket)) {
            throw new HttpClientErrorException(HttpStatus.BAD_REQUEST, "티켓 이메일 불일치");
        }

        redis.delete(key);

        if (membersRepository.existsByEmail(email)) {
            throw new HttpClientErrorException(HttpStatus.CONFLICT, "이미 가입된 이메일");
        }

        Members m = Members.builder()
                .email(email)
                .pwd(pe.encode(request.password()))
                .name(request.name())
                .nickname("퍼즐이")
                .profile("default.png")
                .role("ROLE_USER")
                .build();

        membersRepository.save(m);

    }
}
