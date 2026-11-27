package com.mesutpiskin.keycloak.auth.email;

public class EmailConstants {
	public static String CODE = "emailCode";
	public static String CODE_LENGTH = "length";
	public static String CODE_TTL = "ttl";
	public static int DEFAULT_LENGTH = 6;
	public static int DEFAULT_TTL = 300;
	/** Message key of the field error shown when the entered code has expired. */
	public static String EXPIRED_CODE_MESSAGE = "emailCodeExpired";
}
