#!/usr/bin/env perl

# Advanced Allow/Deny Filter parsing in lfd.pl and csf.pl (CVE-2026-65639).
#
# Both scripts carry their own copy of linefilter(), which turns an allow/deny
# entry into iptables command strings. The subs are loaded from the scripts in
# this checkout and exercised in two ways:
#
# - with a recording command funnel, to compare the generated command strings
#   against the ones v15.04 built (fixtures/linefilter-v15.04.txt)
# - with the script's real command funnel and a stand-in iptables, to prove
#   that a hostile port or owner value reaches iptables as one literal
#   argument instead of being run by the shell
#
# The fixture is generated from a v15.04 tree, never from the current one:
#
#   CSF_TEST_REPO_ROOT=/path/to/v15.04 LINEFILTER_WRITE_FIXTURE=1 \
#       prove .github/tests/unit/linefilter.t

use strict;
use warnings;

use FindBin qw($Bin);
use Test::More;
use File::Temp qw(tempdir);
use Cwd qw(getcwd);
use lib "$Bin/../lib";

use TestBootstrap qw(repo_root);
use ConfigServer::CheckIP qw(checkip);

my $fixture = "$Bin/fixtures/linefilter-v15.04.txt";

# script => the sub that linefilter() hands its command strings to
my %scripts = (
    'lfd.pl' => 'iptablescmd',
    'csf.pl' => 'syscommand',
);

my @rules = (
    '192.0.2.10',
    '192.0.2.0/24',
    '2001:db8::1',
    '2001:db8::/32',
    'tcp|in|d=3306|s=192.0.2.10',
    'tcp|out|d=22|d=192.0.2.10',
    'd=22|s=192.0.2.10',
    'udp|in|d=53|s=192.0.2.0/24',
    'udp|out|d=123|d=192.0.2.10',
    'tcp|in|d=22,80,443|s=192.0.2.10',
    'tcp|in|d=2000_3000|s=192.0.2.10',
    'tcp|in|s=1024_65535|s=192.0.2.10',
    'tcp|in|d=ssh|s=192.0.2.10',
    'icmp|in|d=ping|s=192.0.2.10',
    'icmp|in|d=echo-request|s=192.0.2.10',
    'icmp|in|d=3/4|s=192.0.2.10',
    'tcp|out|d=80||u=99',
    'tcp|out|d=80||u=nobody',
    'tcp|out|d=25||g=mail',
    'tcp|out|d=80,443||u=0',
    'tcp:in:d=22:s=192.0.2.10',
    'tcp|in|d=22|s=2001:db8::1',
    'TCP|IN|D=22|S=192.0.2.10',
    'example.com',
    'tcp|in|d=22|s=example.com',
    'tcp|in|d=22',
);

# how linefilter() is called: [ label, chain for allow, chain for deny, delete ]
my @modes = (
    [ 'plain',  '',       '',      0 ],
    [ 'chain',  'GALLOW', 'GDENY', 0 ],
    [ 'delete', '',       '',      1 ],
);

my %package;

sub load_script {
    my ($script) = @_;
    return $package{$script} if $package{$script};

    my $funnel = $scripts{$script};
    my $path   = repo_root() . "/$script";
    open( my $fh, '<', $path ) or die "Cannot read $path: $!";
    my $source = do { local $/; <$fh> };
    close($fh);

    ( my $package = "Local::Linefilter::$script" ) =~ s/\.pl$//;

    # shellarg() does not exist in a v15.04 tree, which is only loaded to
    # write the fixture
    my $code = '';
    for my $name ( 'shellarg', 'linefilter', $funnel ) {
        if ( $source =~ /^(sub \Q$name\E \{.*?^\})/ms ) {
            $code .= "$1\n";
        }
        elsif ( $name ne 'shellarg' ) {
            die "sub $name not found in $script";
        }
    }

    # lfd.pl removes one rule through its list form syscommand()
    my $syscommand = $funnel eq 'syscommand' ? '' : 'sub syscommand { my ($line, @cmd) = @_; push @recorded, join(" ", @cmd); return }';

    eval <<"PERL" or die "Cannot load $script: $@";
package $package;
no strict;
no warnings;
use IPC::Open3;
our \@recorded;
sub checkip { return ConfigServer::CheckIP::checkip(\@_) }
sub logfile {} sub domessenger {} sub ipsetadd {} sub ipsetdel {}
sub csflock { return 0 } sub iptableslock {} sub checkvps { return 0 }
sub cleanup {} sub error {}
$syscommand
$code
1;
PERL

    return $package{$script} = $package;
}

sub set_globals {
    my ( $package, %override ) = @_;

    no strict 'refs';
    %{"${package}::config"} = (
        IPTABLES     => '/sbin/iptables',
        IP6TABLES    => '/sbin/ip6tables',
        IPTABLESWAIT => '--wait',
        IPV6         => 1,
        DROP         => 'DROP',
        DROP_OUT     => 'REJECT',
        LF_IPSET     => 0,
        WAITLOCK     => 0,
        DEBUG        => 0,
        VPS          => 0,
        %override,
    );
    ${"${package}::ethdevin"}   = '! -i lo';
    ${"${package}::ethdevout"}  = '! -o lo';
    ${"${package}::eth6devin"}  = '! -i lo';
    ${"${package}::eth6devout"} = '! -o lo';
    ${"${package}::accept"}     = 'ACCEPT';
    ${"${package}::verbose"}    = '';
    ${"${package}::masterpid"}  = $$;
    ${"${package}::faststart"}  = 0;
    @{"${package}::recorded"}   = ();
    @{"${package}::$_"}         = () for qw(faststart4 faststart6 faststart4nat faststart6nat);

    return;
}

# The command strings linefilter() builds, captured before they are run
sub commands_for {
    my ( $script, $rule, $ad, $chain, $delete, $faststart ) = @_;

    my $package = load_script($script);
    my $funnel  = $scripts{$script};
    set_globals($package);

    no strict 'refs';
    no warnings 'redefine';
    ${"${package}::faststart"} = $faststart;
    local *{"${package}::$funnel"} = sub { push @{"${package}::recorded"}, $_[1]; return };
    &{"${package}::linefilter"}( $rule, $ad, $chain, $delete );

    return @{"${package}::recorded"};
}

sub matrix {
    my ($code) = @_;

    for my $script ( sort keys %scripts ) {
        for my $faststart ( 0, 1 ) {
            for my $ad ( 'allow', 'deny' ) {
                for my $mode (@modes) {
                    my ( $label, $allowchain, $denychain, $delete ) = @{$mode};
                    my $chain = $ad eq 'allow' ? $allowchain : $denychain;
                    for my $rule (@rules) {
                        my @commands = commands_for( $script, $rule, $ad, $chain, $delete, $faststart );
                        $code->( join( "\t", $script, "faststart=$faststart", $ad, $label, $rule ), @commands );
                    }
                }
            }
        }
    }

    return;
}

if ( $ENV{LINEFILTER_WRITE_FIXTURE} ) {
    open( my $out, '>', $fixture ) or die "Cannot write $fixture: $!";
    print $out "# Command strings built by linefilter() in lfd.pl and csf.pl as released in v15.04.\n";
    print $out "# Generated by linefilter.t (see its header), do not edit by hand.\n";
    print $out "# script, FASTSTART, allow/deny, call mode, entry, then one field per command\n";
    matrix( sub { print $out join( "\t", @_ ), "\n" } );
    close($out);
    plan skip_all => "fixture written from " . repo_root();
}

# Runs linefilter() through the script's real command funnel. iptables is a
# stand-in that records each argument, and the working directory is a scratch
# directory, so a command injected through a rule would leave a file behind.
sub run_for_real {
    my ( $script, $rule, $ad, $chain, $faststart ) = @_;

    my $package = load_script($script);
    my $dir     = tempdir( CLEANUP => 1 );
    my $log     = "$dir/argv.log";

    open( my $fake, '>', "$dir/iptables" ) or die $!;
    print $fake "#!/bin/sh\n", "echo CALL >> '$log'\n", "for arg in \"\$@\"; do printf '%s\\n' \"\$arg\" >> '$log'; done\n";
    close($fake);
    chmod( 0755, "$dir/iptables" );

    set_globals( $package, IPTABLES => "$dir/iptables", IP6TABLES => "$dir/iptables" );

    my $cwd = getcwd();
    chdir($dir) or die $!;
    {
        no strict 'refs';
        ${"${package}::faststart"} = $faststart;
        &{"${package}::linefilter"}( $rule, $ad, $chain );
    }
    chdir($cwd) or die $!;

    my @calls;
    if ( open( my $in, '<', $log ) ) {
        while ( my $line = <$in> ) {
            chomp $line;
            if   ( $line eq 'CALL' ) { push @calls, [] }
            else                     { push @{ $calls[-1] }, $line }
        }
        close($in);
    }

    no strict 'refs';
    return {
        calls    => \@calls,
        injected => ( -e "$dir/injected" ? 1 : 0 ),
        batch    => [ @{"${package}::faststart4"} ],
    };
}

subtest 'documented entries build the same commands as v15.04' => sub {
    open( my $in, '<', $fixture ) or die "Cannot read $fixture: $!";
    my %expected;
    while ( my $line = <$in> ) {
        chomp $line;
        next if $line =~ /^#/;
        my ( $script, $faststart, $ad, $mode, $rule, @commands ) = split( /\t/, $line, -1 );
        $expected{ join( "\t", $script, $faststart, $ad, $mode, $rule ) } = join( "\n", @commands );
    }
    close($in);

    my ( %total, %different );
    matrix(
        sub {
            my ( $case, @commands ) = @_;
            my ( $script, $faststart, $ad, $mode ) = split( /\t/, $case );
            my $group = "$script $ad $mode $faststart";
            $total{$group}++;
            return if defined $expected{$case} and $expected{$case} eq join( "\n", @commands );
            $different{$group}++;
            diag( "$case\n  v15.04: " . ( $expected{$case} // '(not in fixture)' ) . "\n  now:    " . join( "\n", @commands ) );
        }
    );

    is( scalar( keys %expected ), 2 * 2 * 2 * @modes * @rules, 'fixture covers every case' );
    for my $group ( sort keys %total ) {
        is( $different{$group} // 0, 0, "$group: $total{$group} entries unchanged" );
    }
};

for my $script ( sort keys %scripts ) {
    my $package = load_script($script);

    subtest "$script: shellarg quotes only what a shell would act on" => sub {
        no strict 'refs';
        my $shellarg = \&{"${package}::shellarg"};
        set_globals($package);

        for my $value ( '22', '2000_3000', '22,80,443', 'echo-request', '3/4', 'nobody', 'first.last', '2001:db8::1', '' ) {
            is( $shellarg->($value), $value, "[$value] is returned unchanged" );
        }

        is( $shellarg->('22;id'),         q{'22;id'},        'command separator is quoted' );
        is( $shellarg->('$(id)'),         q{'$(id)'},        'command substitution is quoted' );
        is( $shellarg->('`id`'),          q{'`id`'},         'backticks are quoted' );
        is( $shellarg->('22|id'),         q{'22|id'},        'pipe is quoted' );
        is( $shellarg->('22&id'),         q{'22&id'},        'background operator is quoted' );
        is( $shellarg->('22>file'),       q{'22>file'},      'redirection is quoted' );
        is( $shellarg->('machine$'),      q{'machine$'},     'account name ending in $ is quoted, not refused' );
        is( $shellarg->('first.last@ad'), q{'first.last@ad'}, 'unusual but harmless value is quoted, not refused' );
        is( $shellarg->(q{a'b}),          q{'a'\''b'},       'embedded single quote is escaped' );
        is( $shellarg->("22\n"),          "'22\n'",          'trailing newline is quoted' );

        ${"${package}::faststart"} = 1;
        is( $shellarg->('22;id'), '22;id', 'FASTSTART batch entries are left as they are' );
    };

    subtest "$script: hostile port value is one literal iptables argument" => sub {
        my $rule = 'tcp|in|d=22;echo>injected;#|s=192.0.2.10';

        my @commands = commands_for( $script, $rule, 'deny', 'GDENY', 0, 0 );
        is( scalar(@commands), 1, 'one command is built' );
        like( $commands[0], qr/ --dport '22;echo>injected;#' /, 'the port value is single quoted' );

        my $run = run_for_real( $script, $rule, 'deny', 'GDENY', 0 );
        is( $run->{injected},             0, 'the injected command did not run' );
        is( scalar( @{ $run->{calls} } ), 1, 'iptables was called once' );
        is_deeply(
            $run->{calls}[0],
            [ '--wait', '-A', 'GDENYIN', '!', '-i', 'lo', '-p', 'tcp', '-s', '192.0.2.10', '--dport', '22;echo>injected;#', '-j', 'DROP' ],
            'iptables received the value as a single argument and the rest of the rule intact'
        );
    };

    subtest "$script: quoting cannot be closed from inside the value" => sub {
        my $run = run_for_real( $script, q{tcp|in|d=22';echo>injected;'|s=192.0.2.10}, 'deny', 'GDENY', 0 );
        is( $run->{injected}, 0, 'the injected command did not run' );
        is( $run->{calls}[0][11], q{22';echo>injected;'}, 'iptables received the value with its quotes' );
    };

    subtest "$script: DynDNS style entry with a hostile prefix" => sub {
        my $run = run_for_real( $script, 'tcp:in:d=22;echo>injected;#:s=192.0.2.10', 'allow', 'GDYN', 0 );
        is( $run->{injected},     0,                    'the injected command did not run' );
        is( $run->{calls}[0][11], '22;echo>injected;#', 'iptables received the value as a single argument' );
    };

    subtest "$script: FASTSTART entries never reach a shell" => sub {
        my $run = run_for_real( $script, 'tcp|in|d=22;echo>injected;#|s=192.0.2.10', 'deny', 'GDENY', 1 );
        is( $run->{injected},             0, 'the injected command did not run' );
        is( scalar( @{ $run->{calls} } ), 0, 'nothing was executed' );
        is( scalar( @{ $run->{batch} } ), 1, 'the rule was queued for iptables-restore' );
    };
}

subtest 'csf.pl: owner values' => sub {
    my $run = run_for_real( 'csf.pl', 'tcp|out|d=80||u=machine$', 'allow', '', 0 );
    is( $run->{calls}[0][-3], 'machine$', 'an account name ending in $ reaches iptables unchanged' );

    $run = run_for_real( 'csf.pl', 'tcp|out|d=80||u=0;echo>injected;#', 'allow', '', 0 );
    is( $run->{injected},     0,                   'a hostile uid did not run a command' );
    is( $run->{calls}[0][-3], '0;echo>injected;#', 'iptables received the uid as a single argument' );

    $run = run_for_real( 'csf.pl', 'tcp|out|d=80||g=0;echo>injected;#', 'allow', '', 0 );
    is( $run->{injected},     0,                   'a hostile gid did not run a command' );
    is( $run->{calls}[0][-3], '0;echo>injected;#', 'iptables received the gid as a single argument' );
};

done_testing;
