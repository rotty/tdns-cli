-- vim: set expandtab shiftwidth=4:

-- SPDX-License-Identifer: MIT

-- See
-- <https://doc.powerdns.com/authoritative/dnsupdate.html#update-policy>
-- for details.

-- Remark 2025-02-15: Changes take effect only after daemon restart (or reload, we haven't tested that).

function check_acls(acls, update)
   -- Safeguard against incomplete update record
   if update.zone == nil or update.entry == nil or update.remote == nil then
      return false
   end

   -- TODO: Add support for `acl.types`.
   for _, acl in ipairs(acls) do
      if
         update.zone == acl.zone and
         update.entry == acl.entry and
         (acl.remote == nil or (update.remote == acl.remote)) and
         (acl.key == nil or (update.key == acl.key))
      then
         return true
      end
   end
   return false
end

function fmt_update(update)
   local key = update.key or 'no key'
   return string.format("update by %s entry %s in zone %s using %s", update.remote, update.entry, update.zone, key)
end

-- This function would be unneeded with the `makeRelative` function in pdns 4.2
function strip_suffix(s, suffix)
   if s:len() < suffix:len() then
      return nil
   end
   local tail = s:sub(-suffix:len())
   if tail == suffix then
      return s:sub(1, s:len() - suffix:len())
   end
   return nil
end

function tsig_identifier(key)
   -- This check should be straightforward; just a check for `nil`,
   -- ideally. However, at least on pnds 4.1.6, for a missing TSIG
   -- key, the value is not `nil`, but a apparently a `DNSName`
   -- instance that happens to return an exception upon calling
   -- `toString()`, so catch that exception and detect the "missing"
   -- value that way.
   local ok, name = pcall(function () return key:toString() end)
   if not ok then
      return nil
   end
   return strip_suffix(name, '.')
end

function make_updatepolicy(config)
   local acls = config.acls
   local verbose = config.verbose
   local policy_name = config.name

   -- Default config values
   if policy_name == nil then
      policy_name = 'updatepolicy'
   end
   if verbose == nil then
      verbose = true
   end

   function policy(input)
      local zone_name = input:getZoneName()
      local zone_suffix = "." .. zone_name:toString()
      local tsig_name = input:getTsigName()
      local entry = strip_suffix(input:getQName():toString(), zone_suffix)

      local update = {
         zone=strip_suffix(zone_name:toString(), '.'),
         entry=entry,
         remote=input:getRemote():toString(),
         key=tsig_identifier(tsig_name),
      }

      local ok = check_acls(acls, update)
      if verbose then
         if ok then
            print(string.format("%s: accepted %s", policy_name, fmt_update(update)))
         else
            print(string.format("%s: denied %s", policy_name, fmt_update(update)))
         end
      end
      return ok
   end
   return policy
end

-- Zone content alphabetically sorted by entry
UPDATE_ACLS = {
   {zone="example.org", entry="1.tsig-protected", types={"TXT"}, key="1.example.org"},
   {zone="example.org", entry="2.tsig-protected", types={"TXT"}, key="2.example.org"},
   {zone="example.org", entry="3.tsig-protected", types={"TXT"}, key="3.example.org"},
   {zone="example.org", entry="4.tsig-protected", types={"TXT"}, key="4.example.org"},
   {zone="example.org", entry="unprotected", types={"TXT"}},
}

updatepolicy = make_updatepolicy {
   acls=UPDATE_ACLS
}
