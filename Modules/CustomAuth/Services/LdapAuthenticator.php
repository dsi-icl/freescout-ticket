<?php

namespace Modules\CustomAuth\Services;

use Illuminate\Support\Facades\Log;
use App\User;

class LdapAuthenticator
{
    protected $host = 'unixldap.cc.ic.ac.uk';
    protected $port = 389;
    protected $baseDn = 'ou=People,ou=everyone,dc=ic,dc=ac,dc=uk';

    

    public function attempt(string $email, string $password)
    {
        $uid = explode('@', $email)[0];
        $dn = "uid={$uid},{$this->baseDn}";

        $conn = @ldap_connect($this->host, $this->port);
        if (!$conn) {
            Log::error("LDAP: Unable to connect to {$this->host}");
            return null;
        }

        ldap_set_option($conn, LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($conn, LDAP_OPT_REFERRALS, 0);

        if (!@ldap_bind($conn, $dn, $password)) {
            Log::warning("LDAP: Bind failed for {$dn} (" . ldap_error($conn) . ")");
            return null;
        }

        $filter = "(uid={$uid})";
        $search = ldap_search($conn, $this->baseDn, $filter);
        $entries = ldap_get_entries($conn, $search);

        if ($entries['count'] < 1) {
            Log::warning("LDAP: No entries found for {$email}");
            ldap_unbind($conn);
            return null;
        }

        $entry = $entries[0];

        // Find or create a FreeScout user
        $user = User::firstOrNew(['email' => $email]);
        $user->password = bcrypt(str_random(32)); // dummy password
        $user->save();

        ldap_unbind($conn);

        return $user;
    }
}