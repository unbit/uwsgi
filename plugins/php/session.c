#include "common.h"

PS_OPEN_FUNC(uwsgi) {
#if PHP_VERSION_ID >= 80600
	/* save_path is a zend_string since PHP 8.6 */
	PS_SET_MOD_DATA(ZSTR_VAL(save_path));
#else
	PS_SET_MOD_DATA((char *)save_path);
#endif
	return SUCCESS;
}

PS_CLOSE_FUNC(uwsgi) {
	return SUCCESS;
}

PS_READ_FUNC(uwsgi) {
	char *cache = PS_GET_MOD_DATA();
	uint64_t valsize = 0;
	char *value = uwsgi_cache_magic_get(key->val, key->len , &valsize, NULL, cache);
	if (!value) {
		*val = ZSTR_EMPTY_ALLOC();
		return SUCCESS;
	}
	*val = zend_string_init(value, valsize, 0);
	return SUCCESS;
	
}

PS_WRITE_FUNC(uwsgi) {
	char *cache = PS_GET_MOD_DATA();
	if (val->len == 0) return SUCCESS;
	if (!uwsgi_cache_magic_set(key->val, key->len, val->val, val->len, 0, UWSGI_CACHE_FLAG_UPDATE, cache)) {
		return SUCCESS;	
	}
	return FAILURE;
}

PS_DESTROY_FUNC(uwsgi) {
	char *cache = PS_GET_MOD_DATA();
	if (!uwsgi_cache_magic_exists(key->val, key->len, cache))
		return SUCCESS;

	if (!uwsgi_cache_magic_del(key->val, key->len, cache)) {
		return SUCCESS;
	}
	return FAILURE;
}

PS_GC_FUNC(uwsgi) {
	return SUCCESS;
}

#if PHP_VERSION_ID >= 80600
/*
 * Since PHP 8.6 PS_MOD() wants the module to bring its own create_sid and
 * validate_sid functions.  Use the ones PS_MOD() filled in before.
 */
PS_CREATE_SID_FUNC(uwsgi) {
	return php_session_create_id(mod_data);
}

PS_VALIDATE_SID_FUNC(uwsgi) {
	return php_session_validate_sid(mod_data, key);
}
#endif

ps_module ps_mod_uwsgi = {
	PS_MOD(uwsgi)
};

