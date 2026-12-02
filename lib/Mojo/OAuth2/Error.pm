package Mojo::OAuth2::Error;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use Carp;
use Mojo::Util 'term_escape';
use overload '""' => sub ($self, @) { term_escape($self->to_string) };

sub new ($class, %options) {
	croak 'No error given' if not defined $options{error};
	return bless { %options{qw/error description uri/} }, $class;
}

for my $name (qw/error description uri/) {
	my $sub = sub($self) { return $self->{$name} };
	no strict 'refs';
	*{$name} = $sub;
}

sub is_success($self) {
	return !!0
}

sub to_string($self) {
	return $self->{description} // $self->{error};
}

sub throw($self) {
	croak term_escape($self->to_string);
}

1;
