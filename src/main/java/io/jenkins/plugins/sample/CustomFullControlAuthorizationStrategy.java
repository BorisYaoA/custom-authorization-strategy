package io.jenkins.plugins.sample;

import edu.umd.cs.findbugs.annotations.NonNull;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import hudson.Extension;
import hudson.model.Descriptor;
import hudson.security.*;
import java.util.Collections;
import java.util.List;
import jenkins.model.Jenkins;
import org.acegisecurity.acls.sid.GrantedAuthoritySid;
import org.jenkinsci.Symbol;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;

@Extension
@Symbol("customLoggedInUsersCanDoAnything")
public class CustomFullControlAuthorizationStrategy extends AuthorizationStrategy {

    /**
     * Whether to allow anonymous read access, for backward compatibility
     * default is to allow it
     */
    private boolean denyAnonymousReadAccess = false;

    @DataBoundConstructor
    public CustomFullControlAuthorizationStrategy() {}

    @Override
    public ACL getRootACL() {
        return denyAnonymousReadAccess ? AUTHENTICATED_READ : ANONYMOUS_READ;
    }

    @Override
    public List<String> getGroups() {
        return Collections.emptyList();
    }

    /**
     * If true, anonymous read access will be allowed
     */
    public boolean isAllowAnonymousRead() {
        return !denyAnonymousReadAccess;
    }

    @DataBoundSetter
    public void setAllowAnonymousRead(boolean allowAnonymousRead) {
        this.denyAnonymousReadAccess = !allowAnonymousRead;
    }

    private static final SparseACL AUTHENTICATED_READ = new SparseACL(null);
    private static final SparseACL ANONYMOUS_READ = new SparseACL(null);

    static {
        ANONYMOUS_READ.add(new GrantedAuthoritySid("authenticated"), Jenkins.ADMINISTER, true);
        ANONYMOUS_READ.add(ACL.ANONYMOUS, Permission.READ, true);

        AUTHENTICATED_READ.add(new GrantedAuthoritySid("authenticated"), Jenkins.ADMINISTER, true);
    }

    /**
     * @deprecated as of 1.643
     *      Inject descriptor via {@link Inject}.
     */
    @Deprecated
    @Restricted(NoExternalUse.class)
    public static Descriptor<AuthorizationStrategy> DESCRIPTOR;

    @Extension
    @Symbol("loggedInUsersCanDoAnything")
    public static class DescriptorImpl extends Descriptor<AuthorizationStrategy> {
        @SuppressFBWarnings(
                value = "ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD",
                justification = "for backward compatibility")
        public DescriptorImpl() {
            DESCRIPTOR = this;
        }

        @NonNull
        @Override
        public String getDisplayName() {
            return "CustomFullControlAuthorizationStrategy for testing";
        }
    }
}
