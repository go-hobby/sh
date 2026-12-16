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

package org.apache.shardingsphere.encrypt.like;

import org.junit.jupiter.api.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LTest {
    
    private static final String TEXT = "张三abc";
    
    private static final String KEY = "testkey";
    
    private static final String ENCRYPTED = "LceKY3MldMleMlf";
    
    @Test
    void assertCreateMaskWithEmptyKey() {
        assertThrows(IllegalArgumentException.class, () -> L.createMask(""));
    }
    
    @Test
    void assertLikeEncryptWithKey() {
        assertThat(L.likeEncrypt(TEXT, KEY), is(ENCRYPTED));
    }
    
    @Test
    void assertLikeEncryptWithMask() {
        assertThat(L.likeEncrypt(TEXT, L.createMask(KEY)), is(ENCRYPTED));
    }
    
    @Test
    void assertLikeDecryptWithKey() {
        assertThat(L.likeDecrypt(ENCRYPTED, KEY), is(TEXT));
    }
    
    @Test
    void assertLikeDecryptWithMask() {
        assertThat(L.likeDecrypt(ENCRYPTED, L.createMask(KEY)), is(TEXT));
    }
}
