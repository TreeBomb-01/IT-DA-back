package com.treebomb.itda.service.auth;

import com.treebomb.itda.entity.members.Members;
import com.treebomb.itda.repository.MembersRepository;
import com.treebomb.itda.util.CustomUserDetails;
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
    public CustomUserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        Members member = memberRepository.findByEmail(email)
                .orElseThrow (()-> new UsernameNotFoundException("user no found"));

        return new CustomUserDetails(member);
    }
}
