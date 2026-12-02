package Mojo::OAuth2::Authorization;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

sub new($class, %options) {
	return bless {
		%options{qw/client payload/}
	}, $class;
}

sub is_success($self) {
	return !!1;
}

sub payload($self) {
	return { $self->{payload}->%* };
}

sub get_tokens($self, %options) {
	return $self->{client}->get_tokens($self->{payload}, %options);
}

sub get_tokens_p($self, %options) {
	return $self->{client}->get_tokens_p($self->{payload}, %options);
}

1;
