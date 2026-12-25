-- subset of zapret-tests.lua that needs neither root nor network
function test_offline()
	test_run({test_crypto, test_bin, test_time, test_gzip, test_ipstr, test_dissect, test_csum, test_timer})
end