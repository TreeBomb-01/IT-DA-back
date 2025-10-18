package com.treebomb.itda.service.auth;

import com.treebomb.itda.entity.members.Members;
import com.treebomb.itda.repository.MembersRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class SecurityUserDetailsService implements UserDetailsService {

    private final MembersRepository memberRepository;

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        Members member = memberRepository.findByEmail(email)
                .orElseThrow (()-> new UsernameNotFoundException("user no found"));

        // 스프링 제공 User 사용
        return org.springframework.security.core.userdetails.User
                .withUsername(member.getEmail())
                .password(member.getPwd())
                .authorities(member.getRole() != null ? member.getRole() : "ROLE_USER")
                .build();
    }
}
