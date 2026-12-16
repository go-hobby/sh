/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.shardingsphere.encrypt.algorithm.standard;

import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.spi.type.typed.TypedSPILoader;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder.Property;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.stream.Stream;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;

class EncryptLikeFixtureTest {
    
    private static final String ENCRYPTED = "FhpElAFJ1FJ2FJ3";
    
    private final AlgorithmSQLContext algorithmSQLContext = mock(AlgorithmSQLContext.class);
    
    @ParameterizedTest(name = "{0}")
    @MethodSource("fixtureArguments")
    void assertEncrypt(final String name, final String type, final String keyProperty, final String key) {
        EncryptAlgorithm encryptAlgorithm = TypedSPILoader.getService(EncryptAlgorithm.class, type, PropertiesBuilder.build(new Property(keyProperty, key)));
        assertThat(encryptAlgorithm.encrypt("张三abc", algorithmSQLContext), is(ENCRYPTED));
    }
    
    @ParameterizedTest(name = "{0}")
    @MethodSource("fixtureArguments")
    void assertEncryptWithEmptyKey(final String name, final String type, final String keyProperty, final String key) {
        EncryptAlgorithm encryptAlgorithm = TypedSPILoader.getService(EncryptAlgorithm.class, type, PropertiesBuilder.build(new Property(keyProperty, "")));
        assertThat(encryptAlgorithm.encrypt("张三abc", algorithmSQLContext), is(""));
    }
    
    private static Stream<Arguments> fixtureArguments() {
        return Stream.of(
                Arguments.of("AES", "AES.ENCRYPT.LIKE.FIXTURE", "aes-key-value", "0123456789abcdef"),
                Arguments.of("SM4", "SM4.ENCRYPT.LIKE.FIXTURE", "sm4-key", "0123456789abcdef"),
                Arguments.of("RC4", "RC4.ENCRYPT.LIKE.FIXTURE", "rc4-key-value", "0123456789abcdef"));
    }
}
