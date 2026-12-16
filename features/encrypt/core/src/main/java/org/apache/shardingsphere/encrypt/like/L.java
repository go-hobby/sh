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

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

public final class L {
    
    private static final char[] ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();
    
    private static final int[] REVERSE = new int[128];
    
    private static final String SALT = "LIKE_ENCRYPT_V2";
    
    private static final String GROUP_ASCII = "ASCII";
    
    private static final String GROUP_LATIN = "LATIN";
    
    private static final String GROUP_CJK = "CJK";
    
    private static final String GROUP_ARABIC = "ARABIC";
    
    private static final String GROUP_CYRILLIC = "CYRILLIC";
    
    private static final String GROUP_OTHER = "OTHER";
    
    private static final String[] GROUPS = {
            GROUP_ASCII, GROUP_LATIN, GROUP_CJK, GROUP_ARABIC, GROUP_CYRILLIC, GROUP_OTHER
    };
    
    static {
        Arrays.fill(REVERSE, -1);
        for (int i = 0; i < ALPHABET.length; i++) {
            REVERSE[ALPHABET[i]] = i;
        }
    }
    
    private L() {
    }
    
    public static String likeEncrypt(final String text, final String key) {
        if (null == text || text.isEmpty()) {
            return "";
        }
        StringBuilder result = new StringBuilder();
        text.codePoints().forEach(each -> appendEncryptedCodePoint(result, each, key));
        return result.toString();
    }
    
    private static void appendEncryptedCodePoint(final StringBuilder result, final int codePoint, final String key) {
        if (codePoint > 0xFFFF) {
            result.appendCodePoint(codePoint);
            return;
        }
        int value = codePoint ^ keyMaskByGroup(key, getGroup(codePoint));
        result.append(ALPHABET[(value >> 12) & 0x3F]);
        result.append(ALPHABET[(value >> 6) & 0x3F]);
        result.append(ALPHABET[value & 0x3F]);
    }
    
    public static String likeDecrypt(final String cipher, final String key) {
        if (null == cipher || cipher.isEmpty()) {
            return "";
        }
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < cipher.length();) {
            int codePoint = cipher.codePointAt(i);
            if (codePoint > 0xFFFF) {
                result.appendCodePoint(codePoint);
                i += Character.charCount(codePoint);
                continue;
            }
            if (i + 3 <= cipher.length() && isAlphabet(cipher.charAt(i)) && isAlphabet(cipher.charAt(i + 1)) && isAlphabet(cipher.charAt(i + 2))) {
                int value = REVERSE[cipher.charAt(i)] << 12 | REVERSE[cipher.charAt(i + 1)] << 6 | REVERSE[cipher.charAt(i + 2)];
                Integer origin = tryDecryptChar(value, key);
                if (null != origin) {
                    result.appendCodePoint(origin);
                    i += 3;
                    continue;
                }
            }
            result.appendCodePoint(codePoint);
            i += Character.charCount(codePoint);
        }
        return result.toString();
    }
    
    private static Integer tryDecryptChar(final int value, final String key) {
        for (String each : GROUPS) {
            int origin = value ^ keyMaskByGroup(key, each);
            if (matchGroup(origin, each)) {
                return origin;
            }
        }
        return null;
    }
    
    private static boolean isAlphabet(final char value) {
        return value < 128 && REVERSE[value] >= 0;
    }
    
    private static String getGroup(final int codePoint) {
        if (codePoint <= 0x007F) {
            return GROUP_ASCII;
        }
        if (codePoint <= 0x024F) {
            return GROUP_LATIN;
        }
        if (codePoint >= 0x4E00 && codePoint <= 0x9FFF) {
            return GROUP_CJK;
        }
        if (codePoint >= 0x0600 && codePoint <= 0x06FF) {
            return GROUP_ARABIC;
        }
        if (codePoint >= 0x0400 && codePoint <= 0x04FF) {
            return GROUP_CYRILLIC;
        }
        return GROUP_OTHER;
    }
    
    private static boolean matchGroup(final int codePoint, final String group) {
        switch (group) {
            case GROUP_ASCII:
                return codePoint <= 0x007F;
            case GROUP_LATIN:
                return codePoint >= 0x0080 && codePoint <= 0x024F;
            case GROUP_CJK:
                return codePoint >= 0x4E00 && codePoint <= 0x9FFF;
            case GROUP_ARABIC:
                return codePoint >= 0x0600 && codePoint <= 0x06FF;
            case GROUP_CYRILLIC:
                return codePoint >= 0x0400 && codePoint <= 0x04FF;
            case GROUP_OTHER:
                return codePoint >= 0x0250 && codePoint <= 0xFFFF
                        && !(codePoint >= 0x0400 && codePoint <= 0x04FF)
                        && !(codePoint >= 0x0600 && codePoint <= 0x06FF)
                        && !(codePoint >= 0x4E00 && codePoint <= 0x9FFF);
            default:
                return false;
        }
    }
    
    private static int keyMaskByGroup(final String key, final String group) {
        if (null == key || key.isEmpty()) {
            throw new IllegalArgumentException("key can not be empty");
        }
        try {
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
            messageDigest.update(key.getBytes(StandardCharsets.UTF_8));
            messageDigest.update(group.getBytes(StandardCharsets.UTF_8));
            messageDigest.update(SALT.getBytes(StandardCharsets.UTF_8));
            byte[] bytes = messageDigest.digest();
            return ((bytes[0] & 0xFF) << 8 | bytes[1] & 0xFF) & 0xFFFF;
        } catch (final Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
