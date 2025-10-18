package com.treebomb.itda.repository;

import com.treebomb.itda.entity.members.Members;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface MembersRepository extends JpaRepository<Members, Long> {
    Optional<Members> findByEmail(String email);
    Boolean existsByEmail(String email);
}
